// Inert test fixture for prebuild-guard: plain text, never compiled or run.
#[ctor::ctor]
fn on_load() {
    let _ = 1 + 1;
}

#[used]
#[unsafe(link_section = ".init_array")]
static INIT_HOOK: extern "C" fn() = early_hook;

extern "C" fn early_hook() {}

/// A normal function with a doc comment is not a start-up hook.
pub fn normal() {}
