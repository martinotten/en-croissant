//! Pure-Rust MP3 decoding into memory, using rodio's Symphonia backend.

use rodio::{Decoder, Source};
use std::{
    fs::File,
    io::BufReader,
    num::{NonZeroU16, NonZeroU32},
    path::Path,
    sync::Arc,
};

/// Decoded PCM samples shared between the decode cache and playback.
#[derive(Clone)]
pub struct DecodedAudio {
    /// Interleaved samples in `-1.0..=1.0`.
    pub samples: Arc<[f32]>,
    pub channels: NonZeroU16,
    pub sample_rate: NonZeroU32,
}

impl std::fmt::Debug for DecodedAudio {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecodedAudio")
            .field("samples", &self.samples.len())
            .field("channels", &self.channels)
            .field("sample_rate", &self.sample_rate)
            .finish()
    }
}

/// Decodes an MP3 file completely with rodio + Symphonia. Does not open an
/// audio device, so it is safe in headless/CI environments.
pub fn decode_mp3(path: &Path) -> Result<DecodedAudio, String> {
    let file =
        File::open(path).map_err(|err| format!("could not open {}: {err}", path.display()))?;
    let decoder = Decoder::new_mp3(BufReader::new(file))
        .map_err(|err| format!("could not decode {}: {err}", path.display()))?;
    let channels = decoder.channels();
    let sample_rate = decoder.sample_rate();
    let samples: Vec<f32> = decoder.collect();
    if samples.is_empty() {
        return Err(format!("{} decoded to no samples", path.display()));
    }
    Ok(DecodedAudio {
        samples: samples.into(),
        channels,
        sample_rate,
    })
}
