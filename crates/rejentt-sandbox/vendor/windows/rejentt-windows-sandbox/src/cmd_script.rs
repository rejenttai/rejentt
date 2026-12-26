//! Serialize the single script argument used by the Windows command interpreter.

/// Build the native command line for `cmd.exe [/d] /c SCRIPT` invocations.
/// The script is shell syntax. CRT argument escaping would introduce literal
/// backslashes before its quotes. With /s, cmd strips exactly the outer pair.
pub fn cmd_script_command_line(argv: &[String]) -> Option<String> {
    let (program, switch, script, disable_autorun) = match argv {
        [program, switch, script] => (program, switch, script, false),
        [program, disable, switch, script] if disable.eq_ignore_ascii_case("/d") => {
            (program, switch, script, true)
        }
        _ => return None,
    };
    let name = program.rsplit(['/', '\\']).next()?;
    if !(name.eq_ignore_ascii_case("cmd.exe") || name.eq_ignore_ascii_case("cmd"))
        || !switch.eq_ignore_ascii_case("/c")
        || program.contains(['"', '\0'])
        || script.contains('\0')
    {
        return None;
    }
    let options = if disable_autorun { "/d /s /c" } else { "/s /c" };
    Some(format!(r#""{program}" {options} "{script}""#))
}

#[cfg(test)]
#[path = "cmd_script_tests.rs"]
mod tests;
