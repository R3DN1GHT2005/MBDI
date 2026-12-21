#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlFlow {
    Sequential,
    ConditionalBranch,
    DirectJump,
    DirectFarJump { selector: u16, offset: u32 },
    IndirectJump,
    DirectCall,
    IndirectCall,
    FarReturn64,
    Return,
    Other,
}

pub struct DecodedInstruction {
    pub address: u64,
    pub length: u8,
    pub next_address: u64,
    pub direct_target: Option<u64>,
    pub flow: ControlFlow,
}

/// Identifies how control leaves a decoded basic block.
#[derive(Debug)]
pub enum BlockExit {
    Conditional { taken: u64, not_taken: u64 },
    DirectJump { target: u64 },
    IndirectJump,
    DirectCall { target: u64, return_address: u64 },
    DirectFarJump { selector: u16, offset: u32 },
    IndirectCall { return_address: u64 },
    FarReturn64,
    Return,
}
