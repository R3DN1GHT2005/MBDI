#[repr(C)]
#[derive(Debug, PartialEq, Eq)]
struct ProbeState {
    input: u32,
    before_x64: u32,
    x64_low: u32,
    x64_high: u32,
    after_x64: u32,
}

const _: () = {
    assert!(std::mem::size_of::<ProbeState>() == 20);
    assert!(std::mem::offset_of!(ProbeState, input) == 0);
    assert!(std::mem::offset_of!(ProbeState, before_x64) == 4);
    assert!(std::mem::offset_of!(ProbeState, x64_low) == 8);
    assert!(std::mem::offset_of!(ProbeState, x64_high) == 12);
    assert!(std::mem::offset_of!(ProbeState, after_x64) == 16);
};

fn reference_probe(input: u32) -> ProbeState {
    let before_x64 = input.wrapping_add(2);
    let x64_value = (1_u64 << 32) + u64::from(before_x64) * 3;
    let x64_low = x64_value as u32;
    let x64_high = (x64_value >> 32) as u32;

    ProbeState {
        input,
        before_x64,
        x64_low,
        x64_high,
        after_x64: x64_low.wrapping_add(x64_high),
    }
}

#[test]
fn defines_the_expected_state_for_the_wow64_probe() {
    assert_eq!(
        reference_probe(40),
        ProbeState {
            input: 40,
            before_x64: 42,
            x64_low: 126,
            x64_high: 1,
            after_x64: 127,
        },
    );
}
