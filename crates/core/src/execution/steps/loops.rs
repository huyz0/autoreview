//! The loop that runs a table of calls, in each language. The writer of the test
//! only says how a unit is made, how a call is made and what is seen.

use std::path::Path;

use super::super::command::TestLanguage;

/// The line of the test where the loop goes.
pub const LOOP_MARKER: &str = "AUTOREVIEW_LOOP";
/// Lines of a loop that write the results to a file. A test to keep has none.
const FILE_LINE: &str = "@file";

const PYTHON: &str = r#"autoreview_steps = """
STEPS
"""

def autoreview_text(value):
    if value is None:
        return "none"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(map(autoreview_text, value)) + "]"
    return str(value)

autoreview_out = open("RESULTS", "w", encoding="utf-8", errors="replace") #@file
autoreview_first, autoreview_unit, autoreview_calls, autoreview_skip = None, None, [], False
for autoreview_line, autoreview_row in enumerate(autoreview_steps.strip("\n").split("\n"), 1):
    autoreview_call, autoreview_expected = autoreview_row.split(" | ", 1)
    if autoreview_call == "new":
        autoreview_calls, autoreview_skip = [], False
    elif autoreview_skip:
        continue
    else:
        autoreview_calls.append(autoreview_call)
    print("at", autoreview_line, file=autoreview_out, flush=True) #@file
    try:
        if autoreview_call == "new":
            autoreview_unit = autoreview_new()
        else:
            autoreview_name, *autoreview_args = autoreview_call.split(" ")
            autoreview_step(autoreview_unit, autoreview_name, autoreview_args)
        autoreview_got = " | ".join(map(autoreview_text, autoreview_see(autoreview_unit)))
    except KeyboardInterrupt:
        raise
    except BaseException as autoreview_error:  # also what pytest.fail raises
        autoreview_got = f"raised {type(autoreview_error).__name__}: {autoreview_error}"
    autoreview_got = "".join(one if one.isprintable() else "?" for one in autoreview_got[:300])
    if autoreview_got != autoreview_expected:
        autoreview_skip = True
        print("differs", autoreview_line, autoreview_got, file=autoreview_out, flush=True) #@file
        autoreview_first = autoreview_first or f"after new, {', '.join(autoreview_calls)}: expected {autoreview_expected}, got {autoreview_got}"
print("end", file=autoreview_out, flush=True) #@file
assert autoreview_first is None, autoreview_first
"#;

/// The unit is made for each sequence in a scope of its own, as only the driver knows
/// its type. It is also a goroutine of its own, which is all that `t.Fatal` ends.
const GO: &str = r#"autoreviewSteps := `
STEPS
`
autoreviewOut, _ := autoreviewOS.Create("RESULTS") //@file
autoreviewFirst, autoreviewLine := "", 0
for _, autoreviewPart := range strings.Split(strings.TrimRight(autoreviewSteps, "\n"), "\nnew | ")[1:] {
	autoreviewRows := strings.Split("new | "+autoreviewPart, "\n")
	autoreviewAt := 0
	autoreviewFits := func(got string) bool {
		runes := []rune(got)
		if len(runes) > 300 {
			runes = runes[:300]
		}
		got = strings.Map(func(r rune) rune {
			if r < 0x20 || r >= 0x7f && r < 0xa0 || r >= 0x200b && r <= 0x200f || r >= 0x2028 && r <= 0x202e || r >= 0x2060 && r <= 0x206f || r == 0xfeff || r == 0xfffd {
				return '?'
			}
			return r
		}, string(runes))
		expected := strings.SplitN(autoreviewRows[autoreviewAt], " | ", 2)[1]
		if got == expected {
			return true
		}
		fmt.Fprintln(autoreviewOut, "differs", autoreviewLine+autoreviewAt+1, got) //@file
		if autoreviewFirst == "" {
			calls := []string{}
			for _, row := range autoreviewRows[1 : autoreviewAt+1] {
				calls = append(calls, strings.SplitN(row, " | ", 2)[0])
			}
			autoreviewFirst = fmt.Sprintf("after new, %s: expected %s, got %s", strings.Join(calls, ", "), expected, got)
		}
		return false
	}
	autoreviewDone := make(chan bool)
	go func() {
		defer close(autoreviewDone)
		autoreviewEnded := false
		defer func() {
			if why := recover(); why != nil {
				autoreviewFits(fmt.Sprint("panicked: ", why))
			} else if !autoreviewEnded {
				autoreviewFits("ended by t.Fatal or panic(nil)")
			}
		}()
		fmt.Fprintln(autoreviewOut, "at", autoreviewLine+1) //@file
		autoreviewUnit := autoreviewNew(t)
		autoreviewText := func() string {
			seen := []string{}
			for _, value := range autoreviewSee(autoreviewUnit) {
				text, isText := value.(string)
				if !isText {
					text = strings.ReplaceAll(strings.ReplaceAll(fmt.Sprint(value), " ", ","), "<nil>", "none")
				}
				seen = append(seen, text)
			}
			return strings.Join(seen, " | ")
		}
		for autoreviewFits(autoreviewText()) && autoreviewAt+1 < len(autoreviewRows) {
			autoreviewAt++
			fmt.Fprintln(autoreviewOut, "at", autoreviewLine+autoreviewAt+1) //@file
			call := strings.Fields(strings.SplitN(autoreviewRows[autoreviewAt], " | ", 2)[0])
			autoreviewStep(autoreviewUnit, call[0], call[1:])
		}
		autoreviewEnded = true
	}()
	<-autoreviewDone
	autoreviewLine += len(autoreviewRows)
}
fmt.Fprintln(autoreviewOut, "end") //@file
if autoreviewFirst != "" {
	t.Fatal(autoreviewFirst)
}
"#;

const RUST: &str = r#"let autoreview_steps = "
STEPS
";
let mut autoreview_out = std::fs::File::create("RESULTS").unwrap(); //@file
use std::io::Write as _; //@file
let (mut autoreview_first, mut autoreview_calls, mut autoreview_skip) = (None, Vec::new(), false);
let mut autoreview_unit = None;
for (autoreview_line, autoreview_row) in autoreview_steps.trim_matches('\n').split('\n').enumerate() {
    let (autoreview_call, autoreview_expected) = autoreview_row.split_once(" | ").unwrap();
    if autoreview_call == "new" {
        autoreview_calls.clear();
        autoreview_skip = false;
    } else if autoreview_skip {
        continue;
    } else {
        autoreview_calls.push(autoreview_call);
    }
    let _ = autoreview_line;
    writeln!(autoreview_out, "at {}", autoreview_line + 1).unwrap(); //@file
    let autoreview_got = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if autoreview_call == "new" {
            autoreview_unit = None;
            autoreview_unit = Some(autoreview_new());
        } else {
            let call: Vec<&str> = autoreview_call.split(' ').collect();
            autoreview_step(autoreview_unit.as_mut().unwrap(), call[0], &call[1..]);
        }
        let seen: Vec<String> = autoreview_see(autoreview_unit.as_mut().unwrap());
        seen.iter().map(|value| value.replace(", ", ",")).collect::<Vec<_>>().join(" | ")
    }));
    let autoreview_got = autoreview_got.unwrap_or_else(|why| {
        let text = why.downcast_ref::<String>().map(|text| text.as_str());
        format!("panicked: {}", text.or(why.downcast_ref::<&str>().copied()).unwrap_or(""))
    });
    let is_hidden = |c: char| c.is_control() || matches!(c as u32, 0x200b..=0x200f | 0x2028..=0x202e | 0x2060..=0x206f | 0xfeff);
    let autoreview_got: String = autoreview_got.chars().take(300).map(|c| if is_hidden(c) { '?' } else { c }).collect();
    if autoreview_got != autoreview_expected {
        autoreview_skip = true;
        writeln!(autoreview_out, "differs {} {}", autoreview_line + 1, autoreview_got).unwrap(); //@file
        if autoreview_first.is_none() {
            autoreview_first = Some(format!("after new, {}: expected {autoreview_expected}, got {autoreview_got}", autoreview_calls.join(", ")));
        }
    }
}
writeln!(autoreview_out, "end").unwrap(); //@file
if let Some(autoreview_first) = autoreview_first {
    panic!("{}", autoreview_first);
}
"#;

const JAVASCRIPT: &str = r#"const autoreviewSteps = `
STEPS
`
const autoreviewFs/*any*/ = (process/*asany*/).getBuiltinModule ? (process/*asany*/).getBuiltinModule('node:fs') : await import('node:fs') //@file
autoreviewFs.writeFileSync('RESULTS', '') //@file
const autoreviewText = (value/*any*/)/*string*/ =>
  value === undefined || value === null ? 'none' : Array.isArray(value) ? `[${value.map(autoreviewText).join(',')}]` : String(value)
let autoreviewFirst/*any*/ = null
let autoreviewUnit/*any*/ = null
let autoreviewCalls/*any*/ = []
let autoreviewSkip = false
let autoreviewLine = 0
for (const autoreviewRow of autoreviewSteps.slice(1, -1).split('\n')) {
  autoreviewLine += 1
  const autoreviewBar = autoreviewRow.indexOf(' | ')
  const autoreviewCall = autoreviewRow.slice(0, autoreviewBar)
  const autoreviewExpected = autoreviewRow.slice(autoreviewBar + 3)
  if (autoreviewCall === 'new') {
    autoreviewCalls = []
    autoreviewSkip = false
  } else if (autoreviewSkip) {
    continue
  } else {
    autoreviewCalls.push(autoreviewCall)
  }
  autoreviewFs.appendFileSync('RESULTS', `at ${autoreviewLine}\n`) //@file
  let autoreviewGot = ''
  try {
    if (autoreviewCall === 'new') {
      autoreviewUnit = await autoreviewNew()
    } else {
      const [name = '', ...args] = autoreviewCall.split(' ')
      await autoreviewStep(autoreviewUnit, name, args)
    }
    autoreviewGot = (await autoreviewSee(autoreviewUnit)).map(autoreviewText).join(' | ')
  } catch (error/*any*/) {
    autoreviewGot = `threw ${error}`
  }
  autoreviewGot = autoreviewGot.slice(0, 300).replace(/[\p{C}\u2028\u2029]/gu, '?')
  if (autoreviewGot !== autoreviewExpected) {
    autoreviewSkip = true
    autoreviewFs.appendFileSync('RESULTS', `differs ${autoreviewLine} ${autoreviewGot}\n`) //@file
    autoreviewFirst = autoreviewFirst || `after new, ${autoreviewCalls.join(', ')}: expected ${autoreviewExpected}, got ${autoreviewGot}`
  }
}
autoreviewFs.appendFileSync('RESULTS', 'end\n') //@file
if (autoreviewFirst) {
  throw new Error(autoreviewFirst)
}
"#;

/// What a loop does with the results.
#[derive(Clone, Copy)]
pub enum Loop<'a> {
    /// Writes what became of each line to this file, as well as failing.
    Writes(&'a Path),
    /// Only fails, as the test that is kept.
    Fails,
}

/// Whether there is a loop for a language.
pub fn has_loop(language: TestLanguage) -> bool {
    !matches!(language, TestLanguage::Java | TestLanguage::Kotlin)
}

/// `table` as it stands between the quotes of its text. What code gave has no
/// character that can't be seen, as the loops write `?` for these.
fn written(table: &str, language: TestLanguage) -> String {
    match language {
        TestLanguage::Go => table.replace('`', "` + \"`\" + `"),
        TestLanguage::JavaScript | TestLanguage::TypeScript => table.replace('\\', "\\\\").replace('`', "\\`").replace("${", "\\${"),
        _ => table.replace('\\', "\\\\").replace('"', "\\\""),
    }
}

/// `code` with the loop over `table` in the place of the marker, or why not.
pub fn with_loop(code: &str, language: TestLanguage, table: &str, kind: Loop<'_>) -> Result<String, String> {
    let is_marker = |line: &str| line.trim().trim_end_matches(';').trim_start_matches(['/', '#', ' ']) == LOOP_MARKER;
    if code.lines().filter(|line| is_marker(line)).count() != 1 {
        return Err(format!("The test needs exactly one line that says only `{LOOP_MARKER}`, where the loop goes."));
    }
    let text = match language {
        TestLanguage::Python => PYTHON,
        TestLanguage::Go => GO,
        TestLanguage::Rust => RUST,
        TestLanguage::JavaScript | TestLanguage::TypeScript => JAVASCRIPT,
        TestLanguage::Java | TestLanguage::Kotlin => return Err("There is no loop for this language.".into()),
    };
    let results = match kind {
        Loop::Writes(path) => {
            let path = path.to_string_lossy().replace('\\', "/");
            if path.contains(['"', '\'', '\n']) {
                return Err("The directory for results has a name with quotes.".into());
            }
            Some(path)
        }
        Loop::Fails => None,
    };
    let types = [("/*any*/", ": any"), ("/*asany*/", " as any"), ("/*string*/", ": string")];
    let mut made = String::new();
    for line in text.lines() {
        let (line, is_of_file) = match line.split_once(FILE_LINE) {
            Some((line, _)) => (line.trim_end_matches(['/', '#']).trim_end(), true),
            None => (line, false),
        };
        if is_of_file && results.is_none() {
            continue;
        }
        let mut line = line.replace("RESULTS", results.as_deref().unwrap_or_default());
        for (mark, kind) in types {
            line = line.replace(mark, if language == TestLanguage::TypeScript { kind } else { "" });
        }
        made.push_str(&line);
        made.push('\n');
    }
    let (mut whole, mut has_package, mut in_comment) = (String::new(), false, false);
    for line in code.lines() {
        if is_marker(line) {
            let indent = &line[..line.len() - line.trim_start().len()];
            for line in made.lines() {
                // The table is a text, so its lines get no indent.
                match line {
                    "STEPS" => whole.push_str(&written(table.trim_end_matches('\n'), language)),
                    line if line.is_empty() || line.starts_with(['"', '`']) => whole.push_str(line),
                    line => {
                        whole.push_str(indent);
                        whole.push_str(line);
                    }
                }
                whole.push('\n');
            }
            continue;
        }
        whole.push_str(line);
        whole.push('\n');
        if language == TestLanguage::Go && !has_package && !in_comment && line.starts_with("package ") {
            if results.is_some() {
                whole.push_str("\nimport autoreviewOS \"os\"\n");
            }
            has_package = true;
        }
        in_comment = match (line.rfind("/*"), line.rfind("*/")) {
            _ if !in_comment && line.trim_start().starts_with("//") => false,
            (Some(begins), ends) => ends.is_none_or(|ends| ends < begins),
            (None, Some(_)) => false,
            (None, None) => in_comment,
        };
    }
    if language == TestLanguage::Go && !has_package {
        return Err("In Go the driver needs a file of its own, which starts with its package.".into());
    }
    Ok(whole)
}
