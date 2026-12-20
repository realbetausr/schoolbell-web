//! Background thread that rings the bells on the server's audio device.

use crate::model::{ActiveSchedule, Bell};
use chrono::{Datelike, NaiveDate, NaiveDateTime, Timelike, Utc, Weekday};
use chrono_tz::Tz;
use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// State shared between the web handlers and the bell thread.
#[derive(Default)]
pub struct Shared {
    /// The schedule that is currently in force.
    pub active: Option<ActiveSchedule>,
    /// "Szünet": bells are muted.
    pub paused: bool,
    /// Last playback problem, shown on the dashboard.
    pub last_error: Option<String>,
    /// Sound file to play right now (test button; ignores weekday/pause).
    pub test_request: Option<std::path::PathBuf>,
}

pub type SharedState = Arc<Mutex<Shared>>;

pub fn lock(s: &SharedState) -> std::sync::MutexGuard<'_, Shared> {
    s.lock().unwrap_or_else(|p| p.into_inner())
}

/// Mon–Fri only, like the original.
pub fn is_school_day(day: Weekday) -> bool {
    !matches!(day, Weekday::Sat | Weekday::Sun)
}

pub fn now_in(tz: Tz) -> NaiveDateTime {
    Utc::now().with_timezone(&tz).naive_local()
}

/// Reports each wall-clock minute exactly once.
pub struct MinuteTicker {
    last: Option<(NaiveDate, u32, u32)>,
}

impl MinuteTicker {
    /// Starts "already seen" at `now`, so starting the server in the middle
    /// of a bell minute does not ring late.
    pub fn starting_at(now: NaiveDateTime) -> Self {
        Self {
            last: Some(Self::key(now)),
        }
    }

    fn key(now: NaiveDateTime) -> (NaiveDate, u32, u32) {
        (now.date(), now.hour(), now.minute())
    }

    /// True the first time it is called within a new minute.
    pub fn is_new_minute(&mut self, now: NaiveDateTime) -> bool {
        let k = Self::key(now);
        if self.last == Some(k) {
            false
        } else {
            self.last = Some(k);
            true
        }
    }
}

/// Decide what to play at `now` (the sound file), if anything.
pub fn sound_to_play(
    shared: &Shared,
    now: NaiveDateTime,
) -> Option<Result<std::path::PathBuf, String>> {
    if shared.paused || !is_school_day(now.weekday()) {
        return None;
    }
    let active = shared.active.as_ref()?;
    let bell: Bell = active.bell_at(now.hour(), now.minute())?;
    Some(active.paths[bell.index()].clone().ok_or_else(|| {
        format!(
            "A(z) \"{}\" csengetési rendhez nincs hangfájl megadva ({}).",
            active.schedule.title,
            bell.label()
        )
    }))
}

/// Plays one sound at a time; starting a new one stops the previous.
#[derive(Default)]
struct Audio {
    current: Option<(rodio::stream::MixerDeviceSink, rodio::Player)>,
}

impl Audio {
    fn play(&mut self, path: &Path) -> Result<(), String> {
        self.current = None; // stop whatever is playing
        let file = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let sink = rodio::DeviceSinkBuilder::open_default_sink()
            .map_err(|e| format!("Nem nyitható meg a hangkimenet: {e}"))?;
        let player = rodio::play(sink.mixer(), BufReader::new(file))
            .map_err(|e| format!("{}: {e}", path.display()))?;
        self.current = Some((sink, player));
        Ok(())
    }
}

pub fn spawn(shared: SharedState, tz: Tz) {
    std::thread::Builder::new()
        .name("bell-scheduler".into())
        .spawn(move || {
            let mut audio = Audio::default();
            let mut ticker = MinuteTicker::starting_at(now_in(tz));
            loop {
                std::thread::sleep(Duration::from_millis(250));
                let test = lock(&shared).test_request.take();
                if let Some(path) = test {
                    let result = audio.play(&path);
                    lock(&shared).last_error = result.err();
                }
                let now = now_in(tz);
                if !ticker.is_new_minute(now) {
                    continue;
                }
                let job = sound_to_play(&lock(&shared), now);
                let Some(job) = job else { continue };
                let result = job.and_then(|path| audio.play(&path));
                lock(&shared).last_error = result.err();
            }
        })
        .expect("failed to start bell thread");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::tests::{active, sample};
    use chrono::NaiveDate;

    fn at(y: i32, m: u32, d: u32, h: u32, mi: u32, s: u32) -> NaiveDateTime {
        NaiveDate::from_ymd_opt(y, m, d)
            .unwrap()
            .and_hms_opt(h, mi, s)
            .unwrap()
    }

    fn shared() -> Shared {
        Shared {
            active: Some(active(sample())),
            ..Default::default()
        }
    }

    // 2026-12-21 is a Monday, 2026-12-20 a Sunday.
    #[test]
    fn rings_on_weekday_only() {
        let s = shared();
        assert_eq!(
            sound_to_play(&s, at(2026, 12, 21, 7, 50, 0)),
            Some(Ok("/b".into()))
        );
        assert_eq!(
            sound_to_play(&s, at(2026, 12, 20, 7, 50, 0)),
            None,
            "Sunday"
        );
        assert_eq!(
            sound_to_play(&s, at(2026, 12, 19, 7, 50, 0)),
            None,
            "Saturday"
        );
        assert_eq!(sound_to_play(&s, at(2026, 12, 21, 7, 51, 0)), None);
    }

    #[test]
    fn pause_mutes() {
        let mut s = shared();
        s.paused = true;
        assert_eq!(sound_to_play(&s, at(2026, 12, 21, 7, 50, 0)), None);
    }

    #[test]
    fn missing_sound_is_an_error_not_silence() {
        let s = shared();
        assert!(matches!(
            sound_to_play(&s, at(2026, 12, 21, 8, 35, 0)),
            Some(Err(_))
        ));
    }

    #[test]
    fn no_active_schedule_does_nothing() {
        assert_eq!(
            sound_to_play(&Shared::default(), at(2026, 12, 21, 7, 50, 0)),
            None
        );
    }

    #[test]
    fn ticker_fires_once_per_minute_incl_minute_zero_and_new_day() {
        let mut t = MinuteTicker::starting_at(at(2026, 12, 21, 7, 49, 30));
        assert!(
            !t.is_new_minute(at(2026, 12, 21, 7, 49, 59)),
            "start minute is not re-fired"
        );
        assert!(t.is_new_minute(at(2026, 12, 21, 7, 50, 0)));
        assert!(!t.is_new_minute(at(2026, 12, 21, 7, 50, 30)));
        assert!(t.is_new_minute(at(2026, 12, 21, 8, 0, 0)));
        assert!(
            t.is_new_minute(at(2026, 12, 22, 8, 0, 0)),
            "same HH:MM on a new day fires again"
        );
    }

    #[test]
    fn timezone_is_applied() {
        // Budapest is UTC+1 in winter, so local time differs from UTC.
        let utc = Utc::now().naive_utc();
        let bud = now_in(chrono_tz::Europe::Budapest);
        let diff = (bud - utc).num_minutes();
        assert!((55..=125).contains(&diff), "diff {diff}");
    }
}
