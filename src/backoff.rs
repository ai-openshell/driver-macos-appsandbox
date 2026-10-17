// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Exponential poll intervals for waits on child exits and host state.
//!
//! A backoff changes only how soon a condition is observed again. Every caller
//! keeps its own deadline and its own decision rule, so a shorter first
//! interval can make a wait return sooner but never makes it accept a state it
//! would otherwise reject.

use std::time::{Duration, Instant};

/// Poll intervals that start at `first` and double up to `max`.
#[derive(Clone, Debug)]
pub(crate) struct Backoff {
    next: Duration,
    max: Duration,
}

impl Backoff {
    pub(crate) const fn new(first: Duration, max: Duration) -> Self {
        Self { next: first, max }
    }

    /// The interval to wait now; later calls return longer ones.
    pub(crate) fn delay(&mut self) -> Duration {
        let current = self.next.min(self.max);
        self.next = current.saturating_mul(2).min(self.max);
        current
    }

    /// Sleep for the next interval, but not past `deadline`.
    pub(crate) fn sleep_until(&mut self, deadline: Instant) {
        let delay = self.delay();
        let remaining = deadline.saturating_duration_since(Instant::now());
        std::thread::sleep(delay.min(remaining));
    }

    /// Sleep for the next interval, but no longer than what is left of
    /// `budget`, and charge that interval to it. Time spent between sleeps,
    /// on the checks themselves, is not charged.
    pub(crate) fn sleep_within(&mut self, budget: &mut Duration) {
        let delay = self.delay().min(*budget);
        *budget = budget.saturating_sub(delay);
        std::thread::sleep(delay);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intervals_double_to_the_cap() {
        let mut backoff = Backoff::new(Duration::from_millis(25), Duration::from_millis(200));
        let delays: Vec<_> = (0..6).map(|_| backoff.delay().as_millis()).collect();
        assert_eq!(delays, [25, 50, 100, 200, 200, 200]);
    }

    #[test]
    fn first_interval_above_the_cap_is_capped() {
        let mut backoff = Backoff::new(Duration::from_millis(500), Duration::from_millis(50));
        assert_eq!(backoff.delay(), Duration::from_millis(50));
        assert_eq!(backoff.delay(), Duration::from_millis(50));
    }

    #[test]
    fn a_sleep_budget_charges_only_the_sleeps() {
        let mut backoff = Backoff::new(Duration::from_millis(5), Duration::from_millis(50));
        let mut budget = Duration::from_millis(30);
        let started = Instant::now();
        let mut sleeps = 0;
        while !budget.is_zero() {
            // A slow check between sleeps leaves the budget alone.
            std::thread::sleep(Duration::from_millis(10));
            backoff.sleep_within(&mut budget);
            sleeps += 1;
        }
        // 5 + 10 + 15 (capped by what is left) = 30 ms of sleep.
        assert_eq!(sleeps, 3);
        assert!(started.elapsed() >= Duration::from_millis(60));
    }

    #[test]
    fn sleep_never_passes_the_deadline() {
        let mut backoff = Backoff::new(Duration::from_secs(5), Duration::from_secs(5));
        let started = Instant::now();
        backoff.sleep_until(started + Duration::from_millis(20));
        assert!(started.elapsed() < Duration::from_secs(1));
    }
}
