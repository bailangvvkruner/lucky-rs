//! Small lazy shared-value helpers used to keep large embedded JSON catalogs
//! out of the idle working set. A single parsed value can be viewed through
//! several typed handles without duplicating it.
use serde::ser::Serialize as SerializeTrait;
use serde::{Serialize, Serializer};
use std::ops::Deref;
use std::sync::{Arc, OnceLock};

pub struct LazyCell<T> {
    cell: Arc<OnceLock<T>>,
    init: fn() -> T,
}

impl<T> Clone for LazyCell<T> {
    fn clone(&self) -> Self {
        Self { cell: Arc::clone(&self.cell), init: self.init }
    }
}

impl<T> LazyCell<T> {
    pub fn new(init: fn() -> T) -> Self {
        Self { cell: Arc::new(OnceLock::new()), init }
    }
    pub fn get(&self) -> &T {
        self.cell.get_or_init(self.init)
    }
}

pub struct LazyView<T, F> {
    shared: LazyCell<T>,
    pick: fn(&T) -> &F,
}

impl<T, F> LazyView<T, F> {
    pub fn new(shared: LazyCell<T>, pick: fn(&T) -> &F) -> Self {
        Self { shared, pick }
    }
}

impl<T, F> Deref for LazyView<T, F> {
    type Target = F;
    fn deref(&self) -> &F {
        (self.pick)(self.shared.get())
    }
}

impl<T, F: Serialize> Serialize for LazyView<T, F> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        SerializeTrait::serialize(&**self, serializer)
    }
}
