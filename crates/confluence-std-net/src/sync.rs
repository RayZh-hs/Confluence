//! Internal runtime-agnostic zero-`unsafe` synchronization helpers.

#![forbid(unsafe_code)]

use core::future::{Future, poll_fn};
use core::task::{Context, Poll, Waker};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

#[inline]
pub(crate) fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One-shot broadcast notification flag supporting multiple concurrent async waiters without
/// depending on `tokio::sync`.
pub(crate) struct NotifyFlag {
    triggered: AtomicBool,
    waiters: Mutex<Vec<Waker>>,
}

impl NotifyFlag {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            triggered: AtomicBool::new(false),
            waiters: Mutex::new(Vec::new()),
        }
    }

    pub(crate) fn trigger(&self) {
        if self.triggered.swap(true, Ordering::AcqRel) {
            return;
        }
        let to_wake = {
            let mut list = lock_unpoisoned(&self.waiters);
            core::mem::take(&mut *list)
        };
        for waker in to_wake {
            waker.wake();
        }
    }

    #[must_use]
    #[inline]
    pub(crate) fn is_triggered(&self) -> bool {
        self.triggered.load(Ordering::Acquire)
    }

    pub(crate) fn poll_triggered(&self, cx: &mut Context<'_>) -> Poll<()> {
        if self.triggered.load(Ordering::Acquire) {
            return Poll::Ready(());
        }
        let mut list = lock_unpoisoned(&self.waiters);
        if self.triggered.load(Ordering::Acquire) {
            return Poll::Ready(());
        }
        for existing in list.iter_mut() {
            if existing.will_wake(cx.waker()) {
                existing.clone_from(cx.waker());
                return Poll::Pending;
            }
        }
        list.push(cx.waker().clone());
        Poll::Pending
    }

    pub(crate) fn wait(&self) -> impl Future<Output = ()> + Send + '_ {
        poll_fn(|cx| self.poll_triggered(cx))
    }
}
