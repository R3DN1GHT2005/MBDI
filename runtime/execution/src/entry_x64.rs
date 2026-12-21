#[cfg(all(windows, target_arch = "x86_64"))]
mod x64_impl {
    use std::io;

    use mbdi_arch_runtime::x64_gate::X64GuestState;
    use mbdi_interfaces::arch::GuestLocation;

    use crate::runtime_session::{
        PROOF_BLOCK_BUDGET, PROOF_STOP_IP, RunEnd, report_error, run_with_observer,
    };
    use crate::live_source::capture_entry_source;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct CapturedX64 {
        pub rax: u64,
        pub rcx: u64,
        pub rdx: u64,
        pub rbx: u64,
        pub rsp: u64,
        pub rbp: u64,
        pub rsi: u64,
        pub rdi: u64,
        pub r8: u64,
        pub r9: u64,
        pub r10: u64,
        pub r11: u64,
        pub r12: u64,
        pub r13: u64,
        pub r14: u64,
        pub r15: u64,
        pub rflags: u64,
    }

    unsafe fn run(captured: CapturedX64) -> io::Result<RunEnd> {
        let guest = X64GuestState {
            rax: captured.rax,
            rcx: captured.rcx,
            rdx: captured.rdx,
            rbx: captured.rbx,
            rsp: captured.rsp,
            rbp: captured.rbp,
            rsi: captured.rsi,
            rdi: captured.rdi,
            r8: captured.r8,
            r9: captured.r9,
            r10: captured.r10,
            r11: captured.r11,
            r12: captured.r12,
            r13: captured.r13,
            r14: captured.r14,
            r15: captured.r15,
            rflags: captured.rflags | 0x202,
        };

        let source = capture_entry_source(GuestLocation {
            guest_ip: captured.rcx,
            bitness: 64,
        })?;
        run_with_observer(|observe| unsafe {
            crate::windows_x64::run_x64_source_with_observations(
                &source,
                guest,
                PROOF_STOP_IP,
                PROOF_BLOCK_BUDGET,
                observe,
            )
            .map(|_| ())
        })
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn mbdi_runtime_entry_captured_x64(
        captured: *const CapturedX64,
    ) -> u32 {
        if captured.is_null() {
            return 1;
        }
        let captured = unsafe { *captured };
        match unsafe { run(captured) } {
            Ok(RunEnd::Completed) => 0,
            Ok(RunEnd::BudgetExhausted) => 2,
            Err(error) => {
                report_error("mbdi_runtime_entry_captured_x64", &error);
                1
            }
        }
    }

    core::arch::global_asm!(
        r#"
        .text
        .globl mbdi_runtime_entry
mbdi_runtime_entry:
        sub rsp, 0xA0                 // CapturedX64 (136 bytes) + padding
        mov [rsp + 0x00], rax
        mov [rsp + 0x08], rcx         // Original guest entry supplied by the bootstrap
        mov [rsp + 0x10], rdx         // PEB
        mov [rsp + 0x18], rbx
        lea rax, [rsp + 0xA0]
        mov [rsp + 0x20], rax         // rsp original
        mov [rsp + 0x28], rbp
        mov [rsp + 0x30], rsi
        mov [rsp + 0x38], rdi
        mov [rsp + 0x40], r8
        mov [rsp + 0x48], r9
        mov [rsp + 0x50], r10
        mov [rsp + 0x58], r11
        mov [rsp + 0x60], r12
        mov [rsp + 0x68], r13
        mov [rsp + 0x70], r14
        mov [rsp + 0x78], r15
        pushfq
        pop rax
        mov [rsp + 0x80], rax         // rflags

        mov rcx, rsp                  // arg0 = &CapturedX64
        sub rsp, 0x20                 // shadow space
        call mbdi_runtime_entry_captured_x64
        add rsp, 0x20

        mov ecx, eax                  // exit code
        sub rsp, 0x20
        call ExitThread
        hlt
        "#,
    );
}
