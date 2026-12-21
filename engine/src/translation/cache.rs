use std::{
    collections::{HashMap, VecDeque, hash_map::Entry},
    num::NonZeroUsize,
};

use super::{block::BlockExit, source::MappingVersion};

pub struct CachedBlock<C> {
    pub guest_ip: u64,
    pub bitness: u32,
    pub code: C,
    pub exit: BlockExit,
}

struct CacheEntry<C> {
    block: CachedBlock<C>,
    source_bytes: Option<Box<[u8]>>,
}

type BlockKey = (u32, u64);

struct Fifo {
    limit: NonZeroUsize,
    order: VecDeque<BlockKey>,
}

pub struct CodeCache<C> {
    blocks: HashMap<BlockKey, CacheEntry<C>>,
    mapping_version: Option<MappingVersion>,
    fifo: Option<Fifo>,
}

impl<C> Default for CodeCache<C> {
    fn default() -> Self {
        Self {
            blocks: HashMap::new(),
            mapping_version: None,
            fifo: None,
        }
    }
}

impl<C> CodeCache<C> {
    /// Limit resident translations. Hits and replacements keep their original
    /// position. Only a successful insertion of a new key evicts the oldest.
    /// Pass `None` for the default unbounded cache.
    pub fn with_limit(limit: impl Into<Option<NonZeroUsize>>) -> Self {
        Self {
            fifo: limit.into().map(|limit| Fifo {
                limit,
                order: VecDeque::new(),
            }),
            ..Self::default()
        }
    }

    /// Selects one source snapshot for this cache before dispatch.
    pub(crate) fn select_mapping(&mut self, version: Option<MappingVersion>) {
        if self.mapping_version != version {
            self.blocks.clear();
            if let Some(fifo) = &mut self.fifo {
                fifo.order.clear();
            }
            self.mapping_version = version;
        }
    }

    pub fn get(&self, bitness: u32, guest_ip: u64) -> Option<&CachedBlock<C>> {
        self.blocks
            .get(&(bitness, guest_ip))
            .map(|entry| &entry.block)
    }

    pub fn insert(&mut self, block: CachedBlock<C>) -> Option<CachedBlock<C>> {
        self.store(CacheEntry {
            block,
            source_bytes: None,
        })
    }

    fn store(&mut self, entry: CacheEntry<C>) -> Option<CachedBlock<C>> {
        let key = (entry.block.bitness, entry.block.guest_ip);
        if let Some(fifo) = &mut self.fifo
            && !self.blocks.contains_key(&key)
        {
            if fifo.order.len() == fifo.limit.get() {
                let oldest = fifo.order.pop_front().expect("a full cache is nonempty");
                self.blocks.remove(&oldest);
            }
            fifo.order.push_back(key);
        }
        self.blocks
            .insert(key, entry)
            .map(|previous| previous.block)
    }

    pub fn get_or_translate<E>(
        &mut self,
        bitness: u32,
        guest_ip: u64,
        translate: impl FnOnce() -> Result<(C, BlockExit), E>,
    ) -> Result<&CachedBlock<C>, E> {
        self.get_or_translate_entry(bitness, guest_ip, None, || {
            let (code, exit) = translate()?;
            Ok((code, exit, None))
        })
    }

    pub(super) fn get_or_translate_source<'source, E>(
        &mut self,
        bitness: u32,
        guest_ip: u64,
        bytes: &'source [u8],
        translate: impl FnOnce() -> Result<(C, BlockExit, &'source [u8]), E>,
    ) -> Result<&CachedBlock<C>, E> {
        self.get_or_translate_entry(bitness, guest_ip, Some(bytes), || {
            let (code, exit, block_bytes) = translate()?;
            Ok((code, exit, Some(Box::from(block_bytes))))
        })
    }

    fn get_or_translate_entry<E>(
        &mut self,
        bitness: u32,
        guest_ip: u64,
        current_bytes: Option<&[u8]>,
        translate: impl FnOnce() -> Result<(C, BlockExit, Option<Box<[u8]>>), E>,
    ) -> Result<&CachedBlock<C>, E> {
        let key = (bitness, guest_ip);
        let create_entry = || -> Result<CacheEntry<C>, E> {
            let (code, exit, source_bytes) = translate()?;
            Ok(CacheEntry {
                block: CachedBlock {
                    guest_ip,
                    bitness,
                    code,
                    exit,
                },
                source_bytes,
            })
        };

        // Eviction needs access to a second key. Do that before borrowing a
        // map entry and keep the default unbounded path to one lookup.
        if self
            .fifo
            .as_ref()
            .is_some_and(|fifo| fifo.order.len() == fifo.limit.get())
            && !self.blocks.contains_key(&key)
        {
            self.store(create_entry()?);
            return Ok(&self.blocks[&key].block);
        }

        let entry = match self.blocks.entry(key) {
            Entry::Occupied(entry)
                if current_bytes.is_none_or(|current| {
                    entry
                        .get()
                        .source_bytes
                        .as_deref()
                        .is_some_and(|original| current.starts_with(original))
                }) =>
            {
                entry.into_mut()
            }
            Entry::Occupied(mut entry) => match create_entry() {
                Ok(replacement) => {
                    entry.insert(replacement);
                    entry.into_mut()
                }
                Err(error) => {
                    entry.remove();
                    if let Some(fifo) = &mut self.fifo {
                        fifo.order.retain(|queued| *queued != key);
                    }
                    return Err(error);
                }
            },
            Entry::Vacant(entry) => {
                let new_entry = create_entry()?;
                if let Some(fifo) = &mut self.fifo {
                    fifo.order.push_back(key);
                }
                entry.insert(new_entry)
            }
        };
        Ok(&entry.block)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(ip: u64, code: u8) -> CachedBlock<u8> {
        CachedBlock {
            guest_ip: ip,
            bitness: 64,
            code,
            exit: BlockExit::Return,
        }
    }

    #[test]
    fn none_retains_all_translations_and_changed_bytes_replace_a_hit() {
        let mut cache = CodeCache::with_limit(None);
        for ip in 0..2048 {
            cache.insert(block(ip, 1));
        }
        assert_eq!(cache.blocks.len(), 2048);
        assert!(cache.fifo.is_none());
        for byte in [2, 3] {
            let bytes = [byte];
            let translated = cache
                .get_or_translate_source(64, 0, &bytes, || {
                    Ok::<_, ()>((byte, BlockExit::Return, &bytes[..]))
                })
                .unwrap();
            assert_eq!(translated.code, byte);
        }
        assert_eq!(cache.blocks.len(), 2048);
    }

    #[test]
    fn replacing_an_entry_does_not_consume_a_fifo_slot() {
        let mut cache = CodeCache::with_limit(NonZeroUsize::new(2).unwrap());
        cache.insert(block(1, 10));
        cache.insert(block(2, 20));
        assert_eq!(cache.insert(block(1, 11)).unwrap().code, 10);
        assert_eq!(cache.get(64, 1).unwrap().code, 11);
        cache
            .get_or_translate(32, 1, || Ok::<_, ()>((30, BlockExit::Return)))
            .unwrap();
        assert!(cache.get(64, 1).is_none());
        assert_eq!(cache.get(64, 2).unwrap().code, 20);
        assert_eq!(cache.get(32, 1).unwrap().code, 30);
    }

    #[test]
    fn failed_miss_preserves_residents_and_failed_refresh_removes_stale_code() {
        let mut cache = CodeCache::with_limit(NonZeroUsize::MIN);
        let original = [1_u8];
        cache
            .get_or_translate_source(64, 1, &original, || {
                Ok::<_, ()>((10, BlockExit::Return, &original[..]))
            })
            .unwrap();
        assert!(cache.get_or_translate(64, 2, || Err(())).is_err());
        assert_eq!(cache.get(64, 1).unwrap().code, 10);
        assert!(
            cache
                .get_or_translate_source(64, 1, &[2], || Err(()))
                .is_err()
        );
        assert!(cache.get(64, 1).is_none());
        cache.insert(block(2, 20));
        cache.insert(block(3, 30));
        assert!(cache.get(64, 2).is_none());
        assert_eq!(cache.get(64, 3).unwrap().code, 30);
    }

    #[test]
    fn mapping_change_resets_eviction_order() {
        let mut cache = CodeCache::with_limit(NonZeroUsize::new(2).unwrap());
        cache.insert(block(1, 10));
        cache.insert(block(2, 20));
        cache.select_mapping(Some(MappingVersion {
            mapping_id: 1,
            generation: 1,
        }));
        cache.insert(block(2, 21));
        cache.insert(block(1, 11));
        cache.insert(block(3, 30));
        assert!(cache.get(64, 2).is_none());
        assert_eq!(cache.get(64, 1).unwrap().code, 11);
        assert_eq!(cache.get(64, 3).unwrap().code, 30);
    }
}
