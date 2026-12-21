#[cfg(all(windows, target_arch = "x86"))]
mod x86_impl {
    use std::io;

    use mbdi_arch_runtime::x86_gate::X86GuestState;
    use mbdi_interfaces::arch::GuestLocation;

    use crate::runtime_session::{
        PROOF_BLOCK_BUDGET, PROOF_STOP_IP, RunEnd, report_error, run_with_observer,
    };
    use crate::live_source::capture_entry_source;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct CapturedX86 {
        pub eax: u32,
        pub ecx: u32,
        pub edx: u32,
        pub ebx: u32,
        pub esp: u32,
        pub ebp: u32,
        pub esi: u32,
        pub edi: u32,
        pub eflags: u32,
    }

    unsafe fn run(captured: CapturedX86) -> io::Result<RunEnd> {
        let stack = vec![0u8; 1024 * 1024];
        let top = stack.as_ptr() as usize + stack.len();
        let guest_esp = ((top - 0x20) & !0xF) as u32;

        let guest = X86GuestState {
            eax: captured.eax,
            ecx: captured.ecx,
            edx: captured.edx,
            ebx: captured.ebx,
            esp: guest_esp,
            ebp: captured.ebp,
            esi: captured.esi,
            edi: captured.edi,
            eflags: captured.eflags | 0x202,
        };

        let source = capture_entry_source(GuestLocation {
            guest_ip: captured.eax as u64,
            bitness: 32,
        })?;

        let result = run_with_observer(|observe| unsafe {
            crate::windows_x86::run_x86_source_with_observations(
                &source,
                guest,
                PROOF_STOP_IP,
                PROOF_BLOCK_BUDGET,
                observe,
            )
            .map(|_| ())
        });
        drop(stack);
        result
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "cdecl" fn mbdi_runtime_entry_captured_x86(
        captured: *const CapturedX86,
    ) -> u32 {
        if captured.is_null() {
            return 1;
        }
        let captured = unsafe { *captured };
        match unsafe { run(captured) } {
            Ok(RunEnd::Completed) => 0,
            Ok(RunEnd::BudgetExhausted) => 2,
            Err(error) => {
                report_error("mbdi_runtime_entry_captured_x86", &error);
                1
            }
        }
    }

    core::arch::global_asm!(
        r#"
        .text
        .globl _mbdi_runtime_entry
_mbdi_runtime_entry:
        // Original guest entry supplied by the bootstrap.
        pushfd
        push edi
        push esi
        push ebp
        push esp
        push ebx
        push edx
        push ecx
        push eax

        // CapturedX86 {{eax,ecx,edx,ebx,esp,ebp,esi,edi,eflags}}
        sub esp, 36
        mov eax, [esp + 36]      // eax 
        mov [esp + 0], eax
        mov eax, [esp + 40]      // ecx 
        mov [esp + 4], eax
        mov eax, [esp + 44]      // edx
        mov [esp + 8], eax
        mov eax, [esp + 48]      // ebx
        mov [esp + 12], eax
        mov eax, [esp + 52]      // esp saved
        mov [esp + 16], eax
        mov eax, [esp + 56]      // ebp
        mov [esp + 20], eax
        mov eax, [esp + 60]      // esi
        mov [esp + 24], eax
        mov eax, [esp + 64]      // edi
        mov [esp + 28], eax
        mov eax, [esp + 68]      // eflags
        mov [esp + 32], eax

        mov ecx, esp
        push ecx
        call _mbdi_runtime_entry_captured_x86
        add esp, 4

        add esp, 36              // CapturedX86
        add esp, 36              // 9 pushes

        push eax
        call _ExitThread@4
        hlt
        "#,
    );
}
