#ifndef __CORE_STACK_TRACKING__
#define __CORE_STACK_TRACKING__

#include <vmlinux.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

#include <events.h>
#include <common_defs.h>
#include <helpers.h>
#include <retis_context.h>

const volatile unsigned int THREAD_SIZE;

/* Bit used to tag entries in stack_tracking_map during an ftrace window. */
#define FTRACE_WINDOW 1ULL

/* Key bit used to distinguish softirq processing from the interrupted task
 * context when both share the same stack (e.g. local_bh_enable() on
 * PREEMPT_RT or older arm64 kernels).
 */
#define STACK_CTX_SOFTIRQ 1ULL

/* SOFTIRQ_OFFSET from include/linux/preempt.h. Macros are not part of BTF, so
 * it has to be hardcoded. This is fine as it has been stable since v2.6.37.
 */
#define SOFTIRQ_OFFSET (1ULL << 8)

/* The following are upstream fields that depend on the kernel configuration
 * (CONFIG_PREEMPT_RT) or architecture (arm64). They are not guaranteed to be
 * part of the vmlinux.h we generate (which depends on the generating kernel and
 * is trimmed to the types we use), hence their local definitions.
 */

/* CONFIG_PREEMPT_RT only. */
struct task_struct___preempt_rt {
	int softirq_disable_cnt;
} __attribute__((preserve_access_index));

#ifdef __TARGET_ARCH_arm64
/* preempt_count is an int before v5.0 and a u64 overlaid with
 * struct { u32 count; u32 need_resched; } preempt since 396244692232 ("arm64:
 * preempt: Provide our own implementation of asm/preempt.h"). In both cases
 * the first 4 bytes hold the preemption count, regardless of endianness, so
 * read it as an int: CO-RE accepts integer fields of different sizes.
 */
struct thread_info___arm64 {
	int preempt_count;
} __attribute__((preserve_access_index));

/* thread_info is embedded in task_struct since c02433dd6de3 ("arm64: split
 * thread_info from task stack").
 */
struct task_struct___arm64 {
	struct thread_info___arm64 thread_info;
} __attribute__((preserve_access_index));
#endif

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, u64);
	__type(value, u64);
} stack_tracking_map SEC(".maps");

/* we have to pass around `u64 *` otherwise
 * this will fail for the non-kprobe case (&ctx)
 */
__noinline u64 get_base_addr(u64 *saddr)
{
	if (!saddr)
		return 0;

	return *saddr & ~(THREAD_SIZE - 1UL);
}

static __always_inline u64 get_stack_addr(void *ctx, enum kernel_probe_type type)
{
	u64 addr;

	switch (type) {
	case KERNEL_PROBE_KRETPROBE:
		fallthrough;
	case KERNEL_PROBE_KPROBE:
		if (!kprobe_multi_has_cookies()) {
			addr = PT_REGS_SP((struct pt_regs *)ctx);
			break;
		}

		fallthrough;
	default:
		addr = (u64)ctx;
		break;
	}

	/* Sanity check mostly against pt_regs. */
	if (!addr)
		log_error("Unexpected kernel stack base address (0).");

	return addr;
}

/* Determine whether we are currently serving a softirq while sharing the
 * stack with the interrupted task. This happens on PREEMPT_RT, where
 * SOFTIRQ_ON_OWN_STACK is disabled and local_bh_enable() runs softirqs inline
 * (8b1c04acad08 "softirq: Make softirq control and processing RT aware"), and
 * on arm64 before v6.1, where local_bh_enable() also ran softirqs inline
 * until 8eb858c44b98 ("arm64: run softirqs on the per-CPU IRQ stack").
 *
 * On RT, softirq context is tracked in task_struct.softirq_disable_cnt
 * (728b478d2d35 "softirq: Add RT specific softirq accounting"), while on
 * non-RT arm64 it is encoded in thread_info.preempt_count. Use CO-RE field
 * presence so backported kernels are handled without version checks.
 *
 * Similar but more restricted than bpf_in_serving_softirq() in
 * tools/testing/selftests/bpf/bpf_experimental.h.
 */
static __always_inline bool in_serving_softirq_ctx(void)
{
	if (bpf_core_field_exists(struct task_struct___preempt_rt, softirq_disable_cnt)) {
		struct task_struct___preempt_rt *task =
			(void *)bpf_get_current_task();

		return !!(BPF_CORE_READ(task, softirq_disable_cnt) & SOFTIRQ_OFFSET);
	}

#ifdef __TARGET_ARCH_arm64
	if (bpf_core_field_exists(struct task_struct___arm64, thread_info.preempt_count)) {
		struct task_struct___arm64 *task =
			(void *)bpf_get_current_task();

		return !!(BPF_CORE_READ(task, thread_info.preempt_count) &
			 SOFTIRQ_OFFSET);
	}
#endif
	return false;
}

static __always_inline u64 get_stack_base(void *ctx, enum kernel_probe_type type)
{
	u64 stack_addr = get_stack_addr(ctx, type);
	u64 base = get_base_addr(&stack_addr);

	if (base && in_serving_softirq_ctx())
		base |= STACK_CTX_SOFTIRQ;

	return base;
}

static __always_inline long track_stack_update(u64 key, u64 value)
{
	u64 addr = value;

	return bpf_map_update_elem(&stack_tracking_map, &key, &addr, BPF_ANY);
}

static __always_inline long track_stack_end(u64 stack_base)
{
	return bpf_map_delete_elem(&stack_tracking_map, &stack_base);
}

static __always_inline u64 *stack_get_skb_ref(u64 stack_base)
{
	return bpf_map_lookup_elem(&stack_tracking_map, &stack_base);
}

static __always_inline bool stack_in_window(u64 stack_base)
{
	u64 *cur_ref;
	bool in_window = false;

	cur_ref = stack_get_skb_ref(stack_base);
	if (cur_ref)
		in_window = !!(*cur_ref & FTRACE_WINDOW);

	return in_window;
}

#endif /* __CORE_STACK_TRACKING__ */
