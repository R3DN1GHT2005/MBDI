use std::{arch::naked_asm, cell::UnsafeCell, io};

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct X86GuestState {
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

#[repr(C)]
struct X86GateFrame {
    guest: X86GuestState,
    host_esp: u32,
    cache_entry: u32,
    leave_entry: u32,
    next_guest_ip: u32,
}

const _: () = {
    assert!(std::mem::offset_of!(X86GateFrame, guest) == 0);
    assert!(std::mem::offset_of!(X86GuestState, esp) == 16);
    assert!(std::mem::offset_of!(X86GuestState, eflags) == 32);
    assert!(std::mem::offset_of!(X86GateFrame, host_esp) == 36);
    assert!(std::mem::offset_of!(X86GateFrame, cache_entry) == 40);
    assert!(std::mem::offset_of!(X86GateFrame, leave_entry) == 44);
    assert!(std::mem::offset_of!(X86GateFrame, next_guest_ip) == 48);
};

pub struct X86Gate {
    frame: Box<UnsafeCell<X86GateFrame>>,
}

impl X86Gate {
    pub fn new(guest: X86GuestState) -> Self {
        Self {
            frame: Box::new(UnsafeCell::new(X86GateFrame {
                guest,
                host_esp: 0,
                cache_entry: 0,
                leave_entry: 0,
                next_guest_ip: 0,
            })),
        }
    }
    pub fn guest(&self) -> X86GuestState {
        unsafe { (*self.frame.get()).guest }
    }

    pub fn next_guest_ip(&self) -> u32 {
        // The gate is exclusively borrowed while a block is running.
        unsafe { (*self.frame.get()).next_guest_ip }
    }

    pub fn cache_shims(&self) -> ([u8; 5], [u8; 13]) {
        let frame_address = (self.frame.get() as u32).to_le_bytes();

        // mov eax, [guest.eax]
        let mut entry = [0xA1, 0, 0, 0, 0];
        entry[1..5].copy_from_slice(&frame_address);

        let mut exit = [0; 13];

        // mov [guest.eax], eax
        exit[0] = 0xA3;
        exit[1..5].copy_from_slice(&frame_address);

        // mov eax, frame_address
        exit[5] = 0xB8;
        exit[6..10].copy_from_slice(&frame_address);

        // jmp dword ptr [eax + 44]
        exit[10..].copy_from_slice(&[0xFF, 0x60, 0x2C]);

        (entry, exit)
    }

    fn next_ip_slot(&self) -> [u8; 4] {
        let offset = std::mem::offset_of!(X86GateFrame, next_guest_ip) as u32;
        (self.frame.get() as u32 + offset).to_le_bytes()
    }

    pub fn exit_to(&self, target: u32) -> [u8; 23] {
        let (_, leave) = self.cache_shims();
        let mut exit = [0; 23];
        exit[..2].copy_from_slice(&[0xC7, 0x05]); // mov [next_guest_ip], imm32
        exit[2..6].copy_from_slice(&self.next_ip_slot());
        exit[6..10].copy_from_slice(&target.to_le_bytes());
        exit[10..].copy_from_slice(&leave);
        exit
    }

    pub fn emit_direct_call(&self, target: u32, return_address: u32, code: &mut Vec<u8>) {
        code.push(0x68); // push imm32 on the guest stack
        code.extend_from_slice(&return_address.to_le_bytes());
        code.extend_from_slice(&self.exit_to(target));
    }

    pub fn emit_indirect_call(&self, load: &[u8], return_address: u32, code: &mut Vec<u8>) {
        self.emit_exit(load, Some(return_address), code);
    }

    pub fn emit_indirect_jump(&self, load: &[u8], code: &mut Vec<u8>) {
        self.emit_exit(load, None, code);
    }

    pub fn emit_return(&self, cleanup: u16, code: &mut Vec<u8>) {
        // pop eax, then lea esp, [esp + disp32] without changing flags.
        let mut load = [0x58, 0x8D, 0xA4, 0x24, 0, 0, 0, 0];
        load[4..].copy_from_slice(&u32::from(cleanup).to_le_bytes());
        let len = if cleanup == 0 { 1 } else { load.len() };
        self.emit_exit(&load[..len], None, code);
    }

    fn emit_exit(&self, load: &[u8], return_address: Option<u32>, code: &mut Vec<u8>) {
        let (_, leave) = self.cache_shims();
        // Save EAX without touching it. The target may depend on EAX or on
        // the original ESP, including for a call through [esp + displacement].
        code.extend_from_slice(&leave[..5]);
        code.extend_from_slice(load);
        code.push(0xA3); // mov [next_guest_ip], eax
        code.extend_from_slice(&self.next_ip_slot());
        if let Some(address) = return_address {
            code.push(0x68); // push imm32
            code.extend_from_slice(&address.to_le_bytes());
        }
        code.extend_from_slice(&leave[5..]);
    }

    /// # Safety
    /// `cache_entry` must point to live code generated with this gate's shims.
    /// The guest stack and memory must remain valid. The block must use the
    /// supported integer state and reach the exit shim without faults or unwind.
    pub unsafe fn run(&mut self, cache_entry: u64) -> io::Result<()> {
        let cache_entry = u32::try_from(cache_entry).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "cache address exceeds x86 range",
            )
        })?;

        unsafe { enter_x86(self.frame.get(), cache_entry) };
        Ok(())
    }
}

#[unsafe(naked)]
unsafe extern "C" fn enter_x86(_frame: *mut X86GateFrame, _cache_entry: u32) {
    naked_asm!(include_str!("asm/x86_gate.S"));
}
