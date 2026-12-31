//! The statuses that replies and completions carry.
//!
//! A status is a signed OSErr, and 0 means noErr. These numbers stand in for the Offload
//! Manager's errors until it gives them their final numbers.

/// A reply's or a completion's status
pub type Status = i16;

pub const NO_ERR: Status = 0;
/// The request's call is one the device doesn't know.
pub const BAD_CALL: Status = -1;
/// The request names a context that isn't open.
pub const BAD_CONTEXT: Status = -2;
/// The request names a stream the context doesn't have.
pub const BAD_STREAM: Status = -3;
/// The launch names a function that isn't in the context's function table.
pub const BAD_FUNCTION: Status = -4;
/// No function, module or built-in has the name or version asked for.
pub const NOT_FOUND: Status = -5;
/// The launch's arguments are longer than 4096 bytes.
pub const PARAM_TOO_LARGE: Status = -6;
/// A payload or a parameter block is too short or doesn't follow its layout.
pub const BAD_PARAM: Status = -7;
/// The device has no memory or no room left for what was asked.
pub const NO_MEMORY: Status = -8;
/// A built-in's output, or the bytes of a read, didn't fit.
pub const RESULT_TOO_LARGE: Status = -9;
/// The launch's module went away before the launch ran.
pub const CANCELED: Status = -10;
/// A module imports a built-in the device doesn't have.
pub const MISSING_IMPORT: Status = -12;
/// A module image doesn't follow the module format.
pub const BAD_MODULE: Status = -13;
/// A module is for an architecture the device doesn't run.
pub const WRONG_ARCH: Status = -14;
/// A kernel touched memory outside its own regions or ran an instruction it can't, and the
/// device ended its launch.
pub const KERNEL_FAULT: Status = -15;
/// A memory handle isn't one the call may use. It is in use already, it isn't bound yet or was
/// freed, its memory is opaque where plain memory is needed or has another tag, or a range runs
/// past its end.
pub const BAD_MEM: Status = -17;
/// An event handle isn't one the call may use. It is in use already, or it isn't bound yet
/// when a step needs it.
pub const BAD_EVENT: Status = -18;
/// A signature doesn't match its key and hash.
pub const BAD_SIGNATURE: Status = -19;
/// An authentication tag doesn't match, so the data isn't what the sender sealed.
pub const BAD_TAG: Status = -20;
/// The device has no source of random bytes.
pub const NO_RANDOM: Status = -21;
