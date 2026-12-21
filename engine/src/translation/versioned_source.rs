use std::{
    io,
    sync::atomic::{AtomicU64, Ordering},
};

use mbdi_interfaces::{arch::GuestLocation, code_tracking::MappingVersion};

use super::source::{CodeRegion, CodeSource, SourceError};

static NEXT_MAPPING_ID: AtomicU64 = AtomicU64::new(1);

/// Owns the latest snapshot of a single registered code mapping.
pub struct VersionedCodeRegion {
    entry: GuestLocation,
    start_address: u64,
    length: usize,
    version: MappingVersion,
    bytes: Option<Box<[u8]>>,
}

impl VersionedCodeRegion {
    /// The reader must return a complete snapshot of the requested range.
    pub fn capture(
        entry: GuestLocation,
        start_address: u64,
        length: usize,
        read: impl FnOnce(u64, usize) -> io::Result<Box<[u8]>>,
    ) -> io::Result<Self> {
        Self::capture_with_limit(entry, start_address, length, None, read)
    }

    /// Capture at most `max_bytes` from the start of a supplied range.
    /// `None` uses the full range. The entry must remain inside the snapshot.
    /// Refreshes use the same effective length.
    pub fn capture_with_limit(
        entry: GuestLocation,
        start_address: u64,
        available: usize,
        max_bytes: Option<usize>,
        read: impl FnOnce(u64, usize) -> io::Result<Box<[u8]>>,
    ) -> io::Result<Self> {
        let length = available.min(max_bytes.unwrap_or(available));
        let last_address = u64::try_from(length)
            .ok()
            .and_then(|length| length.checked_sub(1))
            .and_then(|offset| start_address.checked_add(offset));

        if !matches!(entry.bitness, 32 | 64)
            || !last_address.is_some_and(|last| {
                (start_address..=last).contains(&entry.guest_ip)
                    && (entry.bitness == 64 || u32::try_from(last).is_ok())
            })
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "entry must be in a valid code range and use a supported bitness",
            ));
        }

        let bytes = read_snapshot(start_address, length, read)?;
        let mapping_id = NEXT_MAPPING_ID
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map_err(|_| io::Error::other("mapping IDs exhausted"))?;

        Ok(Self {
            entry,
            start_address,
            length,
            version: MappingVersion {
                mapping_id,
                generation: 0,
            },
            bytes: Some(bytes),
        })
    }

    /// Refreshes the same mapping with a complete snapshot from the reader.
    pub fn refresh(
        &mut self,
        read: impl FnOnce(u64, usize) -> io::Result<Box<[u8]>>,
    ) -> io::Result<MappingVersion> {
        // A failed refresh must leave the previous snapshot unavailable.
        let previous = self.bytes.take();
        let bytes = read_snapshot(self.start_address, self.length, read)?;

        if previous.as_deref() != Some(bytes.as_ref()) {
            self.version.generation = self
                .version
                .generation
                .checked_add(1)
                .ok_or_else(|| io::Error::other("mapping generation exhausted"))?;
        }

        self.bytes = Some(bytes);
        Ok(self.version)
    }
}

impl CodeSource for VersionedCodeRegion {
    fn entry(&self) -> GuestLocation {
        self.entry
    }

    fn bytes_at(&self, location: GuestLocation) -> Result<&[u8], SourceError> {
        let bytes = self
            .bytes
            .as_deref()
            .ok_or(SourceError::SnapshotUnavailable)?;
        CodeRegion {
            start_address: self.start_address,
            bitness: self.entry.bitness,
            bytes,
        }
        .bytes_at(location)
    }

    fn mapping_version(&self) -> Option<MappingVersion> {
        self.bytes.as_ref().map(|_| self.version)
    }
}

fn read_snapshot(
    address: u64,
    length: usize,
    read: impl FnOnce(u64, usize) -> io::Result<Box<[u8]>>,
) -> io::Result<Box<[u8]>> {
    let bytes = read(address, length)?;
    if bytes.len() != length {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("expected {length} code bytes, got {}", bytes.len()),
        ));
    }

    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENTRY: GuestLocation = GuestLocation {
        guest_ip: 0x1000,
        bitness: 32,
    };

    #[test]
    fn snapshot_limit_applies_to_capture_and_refresh() {
        for (limit, expected) in [(None, 8), (Some(3), 3), (Some(100), 8)] {
            let reader = |_, length| {
                assert_eq!(length, expected);
                Ok(vec![0; length].into_boxed_slice())
            };
            let mut source =
                VersionedCodeRegion::capture_with_limit(ENTRY, 0x1000, 8, limit, reader).unwrap();
            assert_eq!(source.bytes_at(ENTRY).unwrap().len(), expected);
            assert_eq!(source.refresh(reader).unwrap().generation, 0);
            assert!(source.refresh(|_, _| Ok(Box::new([]))).is_err());
            assert_eq!(
                source.bytes_at(ENTRY),
                Err(SourceError::SnapshotUnavailable)
            );
            assert_eq!(source.refresh(reader).unwrap().generation, 1);
        }
    }

    #[test]
    fn invalid_ranges_fail_before_calling_the_reader() {
        for (entry, base, limit) in [
            (ENTRY, 0x1000, Some(0)),
            (ENTRY, 0x0fff, Some(1)),
            (
                GuestLocation {
                    guest_ip: u64::from(u32::MAX),
                    bitness: 32,
                },
                u64::from(u32::MAX),
                None,
            ),
        ] {
            let result = VersionedCodeRegion::capture_with_limit(entry, base, 8, limit, |_, _| {
                panic!("unexpected read")
            });
            assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::InvalidInput));
        }
    }
}
