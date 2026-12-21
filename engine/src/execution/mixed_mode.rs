use std::io;

use mbdi_interfaces::arch::GuestLocation;

pub struct FlatCodeSegment {
    pub selector: u16,
    pub bitness: u32,
}

pub fn resolve_flat_far_jump(
    selector: u16,
    offset: u32,
    segments: &[FlatCodeSegment],
) -> io::Result<GuestLocation> {
    let mut matching = segments
        .iter()
        .filter(|segment| segment.selector == selector);

    let segment = matching.next().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            format!("unsupported far jump selector {selector:#06x}"),
        )
    })?;

    if matching.next().is_some() || !matches!(segment.bitness, 32 | 64) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid code segment configuration for {selector:#06x}"),
        ));
    }

    Ok(GuestLocation {
        guest_ip: u64::from(offset),
        bitness: segment.bitness,
    })
}

pub fn resolve_flat_far_return64_to_x86(
    stack_at_rsp: &[u8],
    segments: &[FlatCodeSegment],
) -> io::Result<(GuestLocation, usize)> {
    const FRAME_LEN: usize = 16;

    let frame = stack_at_rsp.first_chunk::<FRAME_LEN>().ok_or_else(|| {
        io::Error::new(io::ErrorKind::UnexpectedEof, "truncated far return frame")
    })?;

    let mut offset_bytes = [0; 8];
    offset_bytes.copy_from_slice(&frame[..8]);

    let offset = u32::try_from(u64::from_le_bytes(offset_bytes)).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "far return address exceeds x86 range",
        )
    })?;

    let selector = u16::from_le_bytes([frame[8], frame[9]]);
    let next = resolve_flat_far_jump(selector, offset, segments)?;

    if next.bitness != 32 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "expected an x86 target for the far return",
        ));
    }

    Ok((next, FRAME_LEN))
}
