use std::{fs, os::unix::fs::MetadataExt};

use anyhow::{bail, Result};
use btf_rs::Type;
use caps::{self, CapSet, Capability};
use log::warn;

use super::{inspect, kernel_version::KernelVersionReq};

/// Check various prerequisites for Retis to properly work, allowing to bail out
/// early and to explain what isn't compatible to the user. This helper can also
/// be used to show warning or information that do not prevent Retis from
/// starting.
pub(crate) fn collection_prerequisites() -> Result<()> {
    // Check if we're running in an unprivileged userns (container) as we'll
    // fail eventually in such case even if we have all the right capabilities
    // and requirements, as we use some bpf(2) calls that needs system-wide
    // capabilities. E.g. BPF_MAP_TYPE_STACK_TRACE.
    if fs::metadata("/proc")?.uid() != 0 {
        warn!("Retis likely runs in an unprivileged userns but need system-wide capabilities for bpf syscalls. It might fail with -EPERM (-1) later.");
    }

    // Check we have CAP_SYS_ADMIN.
    // Needed for converting BPF ids to fds and/or to iterate over BPF objects.
    if !caps::has_cap(None, CapSet::Effective, Capability::CAP_SYS_ADMIN)? {
        bail!("Retis does not have CAP_SYS_ADMIN: can't replace BPF programs.");
    }

    // Check we have CAP_BPF.
    if !caps::has_cap(None, CapSet::Effective, Capability::CAP_BPF)? {
        bail!("Retis does not have CAP_BPF: can't install probes.");
    }

    // Check we have CAP_SYSLOG or permissive settings.
    if !caps::has_cap(None, CapSet::Effective, Capability::CAP_SYSLOG)?
        && (!check_sysctl("kernel.perf_event_paranoid", "0")?
            || !check_sysctl("kernel.kptr_restrict", "0")?)
    {
        bail!("Retis can't read addresses in /proc/kallsyms: set CAP_SYSLOG or see kernel.perf_event_paranoid and kernel.kptr_restrict.");
    }

    // Only initialize the inspector after the capabilities checks.
    let inspector = inspect::inspector()?;
    let kver = inspector.kernel.version();

    // Warn if softirqs can run inline on the current task stack from
    // local_bh_enable() and we have no way to detect that at runtime, as the
    // softirq would then share the stack context with the interrupted task and
    // potentially corrupt stack tracking.
    //
    // On CONFIG_PREEMPT_RT this is signaled by the RT-only task_struct field.
    let preempt_rt = matches!(
        inspector.kernel.get_config_option("CONFIG_PREEMPT_RT"),
        Ok(Some("y"))
    );
    let has_rt_field = inspect::parse_struct("task_struct")?
        .iter()
        .any(|field| field == "softirq_disable_cnt");
    // On arm64, softirqs ran inline on the task stack until
    // do_softirq_own_stack() was added. There is no struct field for this, so
    // check for the function itself instead of a kernel version; this also
    // handles backports. On non-RT arm64 the softirq context is encoded in
    // thread_info::preempt_count, which is always available (thread_info is
    // embedded in task_struct since v4.10), so it can still be handled.
    let arm64 = std::env::consts::ARCH == "aarch64";
    let arm64_no_softirq_stack = arm64
        && !inspector
            .kernel
            .btf
            .resolve_types_by_name("do_softirq_own_stack")
            .map(|types| types.iter().any(|(_, t)| matches!(t, Type::Func(_))))
            .unwrap_or(false);
    let inline_softirq = preempt_rt || arm64_no_softirq_stack;
    let can_detect = has_rt_field || (arm64 && !preempt_rt);
    if inline_softirq && !can_detect {
        warn!(
            "Stack tracking may be unreliable: softirqs sharing the task stack can't be detected."
        );
    }

    // Check for a potential incompatibility when CONFIG_X86_KERNEL_IBT=y on
    // old kernels. For a full explanation see
    // src/core/probe/kernel/bpf/include/helpers.h.
    if let Ok(ksym) = inspector.kernel.get_config_option("CONFIG_X86_KERNEL_IBT") {
        if ksym == Some("y") && KernelVersionReq::parse("< 6.1")?.matches(kver) {
            // get_entry_ip takes CONFIG_X86_KERNEL_IBT into account in
            // bpf_get_func_ip, if not found we might have a problem (but it
            // could have been inlined too...).
            let types = inspector.kernel.btf.resolve_types_by_name("get_entry_ip");
            if types.is_err()
                || !types
                    .unwrap()
                    .iter()
                    .any(|(_, t)| matches!(t, Type::Func(_)))
            {
                warn!(
                    "It is possible Retis will fail to retrieve some events:
On kernels < 6.1, the BPF helper bpf_get_func_ip (used by Retis) might not take \
into account CONFIG_X86_KERNEL_IBT=y (which is set on the running kernel) \
resulting on *some* probes not being able to work properly."
                );
            }
        }
    }

    Ok(())
}

fn check_sysctl(path: &str, value: &str) -> Result<bool> {
    let path = format!("/proc/sys/{}", path.replace('.', "/"));

    match fs::read_to_string(&path) {
        Ok(content) => Ok(content.trim() == value),
        Err(e) => bail!("Coult not read {path}: {e}"),
    }
}
