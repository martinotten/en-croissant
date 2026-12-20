//! Audio output backend.
//!
//! [`RodioSink`] owns a dedicated thread that creates and keeps the rodio
//! output stream alive and mixes queued sounds. Callers only send over an
//! unbounded channel, so they never block on audio work, and dropping the
//! player stops the thread cleanly. If no output device exists (CI/headless),
//! the thread logs one warning and exits; subsequent plays are silent no-ops.

use crate::decode::DecodedAudio;
use crate::selection::SoundKind;
use rodio::{buffer::SamplesBuffer, source::Source, DeviceSinkBuilder, MixerDeviceSink};
use std::{
    sync::{mpsc, Arc},
    thread::JoinHandle,
};

/// A decoded sound ready to play.
#[derive(Clone, Debug)]
pub struct PlayRequest {
    /// Collection id that produced this sound.
    pub collection: String,
    /// Actual kind played (after missing-file fallback).
    pub kind: SoundKind,
    /// Volume in `0.0..=1.0`.
    pub volume: f32,
    /// Decoded samples shared from the per-collection/kind cache.
    pub audio: Arc<DecodedAudio>,
}

/// Playback destination. Production uses [`RodioSink`]; tests inject a
/// recording fake.
pub trait SoundSink: Send + Sync {
    fn play(&self, request: PlayRequest);
}

/// Rodio-backed sink running on its own audio thread.
pub struct RodioSink {
    tx: Option<mpsc::Sender<PlayRequest>>,
}

impl std::fmt::Debug for RodioSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RodioSink")
            .field("started", &self.tx.is_some())
            .finish()
    }
}

impl Default for RodioSink {
    fn default() -> Self {
        Self::new()
    }
}

impl RodioSink {
    /// Starts the audio thread and opens the default output device.
    ///
    /// Never panics: if no device or thread can be created, the sink logs once
    /// and silently drops playback requests.
    pub fn new() -> Self {
        Self::spawn_with(|| DeviceSinkBuilder::open_default_sink().map_err(|err| err.to_string())).0
    }

    fn spawn_with<F>(open: F) -> (Self, Option<JoinHandle<()>>)
    where
        F: FnOnce() -> Result<MixerDeviceSink, String> + Send + 'static,
    {
        let (tx, rx) = mpsc::channel::<PlayRequest>();
        let handle = std::thread::Builder::new()
            .name("ec-sound".to_owned())
            .spawn(move || {
                let mut device = match open() {
                    Ok(device) => device,
                    Err(err) => {
                        log::warn!(
                            "No audio output device available; move sounds are disabled ({err})"
                        );
                        return;
                    }
                };
                device.log_on_drop(false);
                while let Ok(request) = rx.recv() {
                    let source = SamplesBuffer::new(
                        request.audio.channels,
                        request.audio.sample_rate,
                        request.audio.samples.to_vec(),
                    );
                    device.mixer().add(source.amplify(request.volume));
                }
            });
        match handle {
            Ok(handle) => (Self { tx: Some(tx) }, Some(handle)),
            Err(err) => {
                log::warn!(
                    "Could not start sound playback thread; move sounds are disabled ({err})"
                );
                (Self { tx: None }, None)
            }
        }
    }
}

impl SoundSink for RodioSink {
    fn play(&self, request: PlayRequest) {
        if let Some(tx) = &self.tx {
            let _ = tx.send(request);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::num::{NonZeroU16, NonZeroU32};

    fn request() -> PlayRequest {
        PlayRequest {
            collection: "standard".to_owned(),
            kind: SoundKind::Move,
            volume: 0.8,
            audio: Arc::new(DecodedAudio {
                samples: Arc::from([0.0f32; 4]),
                channels: NonZeroU16::new(1).unwrap(),
                sample_rate: NonZeroU32::new(44_100).unwrap(),
            }),
        }
    }

    #[test]
    fn missing_device_is_a_silent_noop() {
        let (sink, handle) = RodioSink::spawn_with(|| Err("no audio device".to_owned()));
        for _ in 0..3 {
            sink.play(request());
        }
        if let Some(handle) = handle {
            handle.join().expect("audio thread must not panic");
        }
    }

    #[test]
    fn dropped_sender_ends_audio_thread() {
        let (sink, handle) = RodioSink::spawn_with(|| Err("no audio device".to_owned()));
        drop(sink);
        if let Some(handle) = handle {
            handle.join().expect("audio thread must exit cleanly");
        }
    }
}
