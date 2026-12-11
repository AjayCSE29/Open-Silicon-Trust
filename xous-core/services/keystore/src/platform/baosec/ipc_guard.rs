/// Releases a value exactly once when dropped.
///
/// Keystore uses this for pages transferred by `Message::Move`. Unlike borrowed
/// pages, moved pages are owned by the receiver and are not returned by the
/// kernel reply path.
pub(crate) struct ReleaseOnDrop<T, F: FnMut(T)> {
    value: Option<T>,
    release: F,
}

impl<T, F: FnMut(T)> ReleaseOnDrop<T, F> {
    pub(crate) fn new(value: Option<T>, release: F) -> Self { Self { value, release } }
}

impl<T, F: FnMut(T)> Drop for ReleaseOnDrop<T, F> {
    fn drop(&mut self) {
        if let Some(value) = self.value.take() {
            (self.release)(value);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::rc::Rc;

    use super::*;

    #[test]
    fn releases_some_value_once_on_drop() {
        let hits = Rc::new(Cell::new(0));
        let observed = Rc::new(Cell::new(0));
        {
            let _guard = ReleaseOnDrop::new(Some(7u32), {
                let hits = Rc::clone(&hits);
                let observed = Rc::clone(&observed);
                move |value| {
                    observed.set(value);
                    hits.set(hits.get() + 1);
                }
            });
            assert_eq!(hits.get(), 0);
        }
        assert_eq!(hits.get(), 1);
        assert_eq!(observed.get(), 7);
    }

    #[test]
    fn does_not_release_none() {
        let hits = Rc::new(Cell::new(0));
        {
            let _guard = ReleaseOnDrop::new(None::<u32>, {
                let hits = Rc::clone(&hits);
                move |_| hits.set(hits.get() + 1)
            });
        }
        assert_eq!(hits.get(), 0);
    }

    #[test]
    fn releases_on_early_scope_exit() {
        fn early_return(hits: Rc<Cell<usize>>) {
            let _guard = ReleaseOnDrop::new(Some(()), move |_| hits.set(hits.get() + 1));
            return;
        }

        let hits = Rc::new(Cell::new(0));
        early_return(Rc::clone(&hits));
        assert_eq!(hits.get(), 1);
    }

    #[test]
    fn explicit_drop_releases_only_once() {
        let hits = Rc::new(Cell::new(0));
        let guard = ReleaseOnDrop::new(Some(()), {
            let hits = Rc::clone(&hits);
            move |_| hits.set(hits.get() + 1)
        });
        drop(guard);
        assert_eq!(hits.get(), 1);
    }
}
