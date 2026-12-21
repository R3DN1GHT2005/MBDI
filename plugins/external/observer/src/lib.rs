mod dispatch;

#[cfg(windows)]
mod plugin;

pub use dispatch::ObservationBuffer;

#[cfg(test)]
mod tests;
