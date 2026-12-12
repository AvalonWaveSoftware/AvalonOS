//! Form state and validation for first-boot setup.
//!
//! Passwords are stored in fixed-capacity byte buffers and are never included
//! in diagnostics. The quality callback must fail closed on helper errors.

/// Number of fields in the first-boot form.
pub const FIELD_COUNT: usize = 7;
/// Maximum number of ASCII bytes accepted in a field.
pub const MAX_FIELD_LEN: usize = 64;

/// A field in display and navigation order.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Field {
    Username,
    Password,
    Confirm,
    Root,
    RootConfirm,
    Grub,
    GrubConfirm,
}

impl Field {
    /// Label used for field-specific diagnostics.
    pub fn label(self) -> &'static str {
        match self {
            Self::Username => "username",
            Self::Password => "password",
            Self::Confirm => "confirm",
            Self::Root => "root password",
            Self::RootConfirm => "root confirm",
            Self::Grub => "GRUB password",
            Self::GrubConfirm => "GRUB confirm",
        }
    }
}

const FIELDS: [Field; FIELD_COUNT] = [
    Field::Username,
    Field::Password,
    Field::Confirm,
    Field::Root,
    Field::RootConfirm,
    Field::Grub,
    Field::GrubConfirm,
];

/// Editable state; on resume, navigation excludes the three daily-user fields.
pub struct Form {
    values: [Vec<u8>; FIELD_COUNT],
    index: usize,
    resume: bool,
}

impl Form {
    /// Create a blank form, starting at root on a resumed setup.
    pub fn new(resume: bool) -> Self {
        Self {
            values: std::array::from_fn(|_| Vec::with_capacity(MAX_FIELD_LEN)),
            index: if resume { 3 } else { 0 },
            resume,
        }
    }

    /// Return the currently selected field.
    pub fn field(&self) -> Field {
        FIELDS[self.index]
    }

    /// Borrow a field without copying its contents.
    pub fn value(&self, field: Field) -> &[u8] {
        let index = FIELDS.iter().position(|f| *f == field).expect("field is in form");
        &self.values[index]
    }

    /// Select an editable field after validation identifies a problem.
    pub fn select(&mut self, field: Field) {
        if let Some(index) = FIELDS.iter().position(|candidate| *candidate == field) {
            if !self.resume || index >= 3 {
                self.index = index;
            }
        }
    }

    /// Advance to the next editable field, wrapping at the end.
    pub fn next(&mut self) {
        self.index = if self.index + 1 == FIELD_COUNT {
            if self.resume { 3 } else { 0 }
        } else {
            self.index + 1
        };
    }

    /// Move to the previous editable field, wrapping at the beginning.
    pub fn previous(&mut self) {
        let first = if self.resume { 3 } else { 0 };
        self.index = if self.index == first {
            FIELD_COUNT - 1
        } else {
            self.index - 1
        };
    }

    /// Append one printable ASCII byte if the field has room.
    pub fn push(&mut self, byte: u8) {
        if (32..=126).contains(&byte) && self.values[self.index].len() < MAX_FIELD_LEN {
            self.values[self.index].push(byte);
        }
    }

    /// Erase the final byte before removing it from the field.
    pub fn backspace(&mut self) {
        if let Some(last) = self.values[self.index].last_mut() {
            *last = 0;
        }
        self.values[self.index].pop();
    }

    /// Validate every editable field before any account or GRUB changes.
    pub fn validate<F, N>(
        &self,
        mut quality: F,
        mut name_available: N,
    ) -> Result<(), (Field, String)>
    where
        F: FnMut(Field, &[u8]) -> Result<(), String>,
        N: FnMut(&str) -> bool,
    {
        if !self.resume {
            let name = std::str::from_utf8(self.value(Field::Username)).unwrap_or("");
            if let Some(error) = valid_name(name, &mut name_available) {
                return Err((Field::Username, error.into()));
            }
            let password = self.value(Field::Password);
            if password.is_empty() {
                return Err((Field::Password, "enter a password".into()));
            }
            if password.len() < 8 {
                return Err((Field::Password, "password must be at least 8 characters".into()));
            }
            if password == name.as_bytes() {
                return Err((Field::Password, "password must not be the username".into()));
            }
            if password != self.value(Field::Confirm) {
                return Err((Field::Confirm, "passwords do not match".into()));
            }
        }
        let root = self.value(Field::Root);
        if root != self.value(Field::RootConfirm) {
            return Err((Field::RootConfirm, "passwords do not match".into()));
        }
        if !root.is_empty() {
            quality(Field::Root, root).map_err(|error| (Field::Root, error))?;
        }
        let grub = self.value(Field::Grub);
        if grub.is_empty() {
            return Err((Field::Grub, "enter a password".into()));
        }
        if grub != self.value(Field::GrubConfirm) {
            return Err((Field::GrubConfirm, "passwords do not match".into()));
        }
        quality(Field::Grub, grub).map_err(|error| (Field::Grub, error))?;
        Ok(())
    }
}

impl Drop for Form {
    fn drop(&mut self) {
        for value in &mut self.values {
            value.fill(0);
        }
    }
}

/// Validate name syntax, reserved names and availability.
pub fn valid_name<F: FnMut(&str) -> bool>(name: &str, available: &mut F) -> Option<&'static str> {
    const RESERVED: &[&str] = &[
        "root", "nobody", "nfsnobody", "daemon", "bin", "sys", "sync", "shutdown", "halt",
        "mail", "operator", "games", "ftp", "systemd-network", "systemd-resolve", "greetd",
        "greeter",
    ];
    if name.is_empty() {
        return Some("enter a username");
    }
    if RESERVED.contains(&name) {
        return Some("that name is reserved");
    }
    let bytes = name.as_bytes();
    if bytes.len() > 32
        || !(bytes[0].is_ascii_lowercase() || bytes[0] == b'_')
        || !bytes[1..].iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-'
        })
    {
        return Some("use a-z, 0-9, _ or - (start with a letter)");
    }
    if !available(name) {
        return Some("that user already exists");
    }
    None
}
