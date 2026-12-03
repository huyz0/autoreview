pub(super) mod callback_fetch;
pub(super) mod cdp;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    delivery, redirects, string_flow, string_literal, text, BindingWrites, Review, Rule, SQL,
};
use crate::analyzers::framework_checks::web::node_calls::literal_property;

const PLAYWRIGHT: &[&str] = &["playwright", "playwright-core", "@playwright/test"];
const PUPPETEER: &[&str] = &["puppeteer", "puppeteer-core"];
const PHANTOM: &[&str] = &["phantom"];
pub(super) const MODULES: &[&str] = &[
    "playwright",
    "playwright-core",
    "@playwright/test",
    "puppeteer",
    "puppeteer-core",
    "phantom",
    "chrome-remote-interface",
];

pub(super) const PLAYWRIGHT_RULE: Rule = Rule {
    id: "javascript-playwright-input-to-browser-code",
    subcategories: &["injection.code"],
    title: "External input becomes Playwright browser program text",
    message: "Use a fixed browser callback and pass external values as its data arguments.",
    reference: "https://playwright.dev/docs/evaluating",
    ..SQL
};

pub(super) const PUPPETEER_RULE: Rule = Rule {
    id: "javascript-puppeteer-input-to-browser-code",
    title: "External input becomes Puppeteer browser program text",
    reference: "https://pptr.dev/api/puppeteer.page.evaluate",
    ..PLAYWRIGHT_RULE
};

pub(super) const PHANTOM_RULE: Rule = Rule {
    id: "javascript-phantom-input-to-browser-code",
    title: "External input becomes PhantomJS browser program text",
    reference: "https://phantomjs.org/api/webpage/method/evaluate-java-script.html",
    ..PLAYWRIGHT_RULE
};

pub(super) const CONTENT_RULE: Rule = Rule {
    id: "javascript-browser-automation-input-to-content",
    subcategories: &["output.html"],
    title: "External input becomes a browser automation document",
    message: "Render a fixed document and insert untrusted values as text. Sanitize HTML before rendering when the feature needs to accept markup.",
    reference: "https://playwright.dev/docs/api/class-page#page-set-content",
    ..PLAYWRIGHT_RULE
};

pub(super) const DESTINATION_RULE: Rule = Rule {
    id: "javascript-browser-automation-input-to-destination",
    subcategories: &["network.ssrf"],
    title: "External input can select a browser automation destination",
    message: "Map request choices to fixed URLs or validate the destination protocol and origin before navigating. Apply the same policy to redirects.",
    reference: "https://playwright.dev/docs/api/class-page#page-goto",
    ..PLAYWRIGHT_RULE
};

pub(super) fn has_hint(source: &str) -> bool {
    MODULES.iter().any(|package| source.contains(package))
        && [
            "evaluate",
            "addInitScript",
            "setContent",
            "goto",
            "property",
            "open",
            "compileScript",
            "navigate",
            "setDocumentContent",
            "printToPDF",
        ]
        .into_iter()
        .any(|method| source.contains(method))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Library {
    Playwright,
    Puppeteer,
    Phantom,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Object {
    Browser,
    Context,
    Page,
    Frame,
    Contexts,
    Pages,
    Frames,
}

#[derive(Clone, Copy)]
struct Proven<'tree> {
    library: Library,
    object: Object,
    pending: bool,
    acquisition: Node<'tree>,
}

pub(super) fn finding<'tree>(
    review: &Review<'tree, '_>,
    site: Node<'tree>,
    registrations: &[Node<'tree>],
    writes: &BindingWrites<'_>,
    input_origin: impl Fn(Node<'tree>) -> Option<Node<'tree>>,
) -> Option<AgentFinding> {
    if review.source.contains("chrome-remote-interface") {
        if let Some(result) = cdp::finding(review, site, registrations, writes, &input_origin) {
            return Some(result);
        }
    }
    let callee = redirects::unparenthesized(site.child_by_field_name("function")?);
    let (
        object,
        Some(
            method @ ("evaluate"
            | "evaluateHandle"
            | "evaluateOnNewDocument"
            | "addInitScript"
            | "setContent"
            | "goto"
            | "property"
            | "open"
            | "openUrl"
            | "evaluateJavaScript"),
        ),
    ) = review.access(callee)?
    else {
        return None;
    };
    let receiver = receiver(review, object, Some(method), writes, 24)?;
    if receiver.pending {
        return None;
    }
    let args = delivery::arguments(site)?;
    let program = redirects::unparenthesized(*args.first()?);
    if args.iter().any(|item| item.kind() == "spread_element") {
        return None;
    }
    if args.len() >= 2
        && (receiver.library == Library::Puppeteer
            || receiver.library == Library::Playwright && args.len() == 2)
        && matches!(receiver.object, Object::Page | Object::Frame)
        && matches!(method, "evaluate" | "evaluateHandle")
    {
        if let Some(result) = callback_fetch::finding(
            review,
            site,
            receiver.acquisition,
            registrations,
            writes,
            &args,
            &input_origin,
        ) {
            return Some(result);
        }
    }
    let (program, rule, cwe) = if receiver.library == Library::Phantom {
        if receiver.object != Object::Page {
            return None;
        }
        match method {
            "property"
                if args.len() == 2
                    && string_literal(
                        delivery::literal_token(review, program, writes),
                        review.source,
                    ) == Some("content") =>
            {
                (redirects::unparenthesized(args[1]), &CONTENT_RULE, "CWE-79")
            }
            "setContent" if args.len() <= 2 => (program, &CONTENT_RULE, "CWE-79"),
            "open" | "openUrl" if args.len() <= 3 => (program, &DESTINATION_RULE, "CWE-918"),
            "evaluateJavaScript" if args.len() == 1 => (program, &PHANTOM_RULE, "CWE-94"),
            _ => return None,
        }
    } else if matches!(method, "setContent" | "goto") {
        if !matches!(receiver.object, Object::Page | Object::Frame) || args.len() > 2 {
            return None;
        }
        if method == "goto" {
            (program, &DESTINATION_RULE, "CWE-918")
        } else {
            (program, &CONTENT_RULE, "CWE-79")
        }
    } else {
        let program = evaluation_program(review, receiver, method, &args, program, site, writes)?;
        let rule = match receiver.library {
            Library::Playwright => &PLAYWRIGHT_RULE,
            Library::Puppeteer => &PUPPETEER_RULE,
            Library::Phantom => return None,
        };
        (program, rule, "CWE-94")
    };
    if !delivery::unlisted_value_reaches(review, site, program, writes) {
        return None;
    }
    let origin = if matches!(method, "goto" | "open" | "openUrl") {
        redirects::destination::origin(
            review,
            program,
            &|value| redirects::destination::initializer(review, value, writes),
            &input_origin,
            24,
        )?
    } else {
        delivery::code_origin(review, program, writes, &input_origin)?
    };
    Some(
        review.finding(
            site,
            rule,
            cwe,
            std::iter::once(origin)
                .chain((program != origin).then_some(program))
                .chain([receiver.acquisition])
                .chain(registrations.iter().copied()),
        ),
    )
}

fn evaluation_program<'tree>(
    review: &Review<'tree, '_>,
    receiver: Proven<'tree>,
    method: &str,
    args: &[Node<'tree>],
    program: Node<'tree>,
    site: Node<'tree>,
    writes: &BindingWrites<'_>,
) -> Option<Node<'tree>> {
    let program = match (receiver.library, receiver.object, method) {
        (Library::Playwright, Object::Page | Object::Frame, "evaluate" | "evaluateHandle")
            if args.len() <= 3 =>
        {
            program
        }
        (Library::Puppeteer, Object::Page | Object::Frame, "evaluate" | "evaluateHandle") => {
            program
        }
        (Library::Puppeteer, Object::Page, "evaluateOnNewDocument") if args.len() == 1 => program,
        (Library::Playwright, Object::Page | Object::Context, "addInitScript") => {
            if args.get(1).is_some_and(|arg| {
                let token = delivery::literal_token(review, *arg, writes);
                !undefined_value(review, token)
            }) {
                return None;
            }
            match review.calls.options_object(program, site) {
                Some(options) => literal_property(options, "content", review.source)??,
                None => program,
            }
        }
        _ => return None,
    };
    Some(program)
}

fn undefined_value<'tree>(review: &Review<'tree, '_>, token: Node<'tree>) -> bool {
    (text(token, review.source) == "undefined" && review.calls.unshadowed(token))
        || (token.kind() == "unary_expression"
            && token
                .child_by_field_name("operator")
                .is_some_and(|operator| operator.kind() == "void")
            && token
                .child_by_field_name("argument")
                .is_some_and(|argument| {
                    matches!(
                        redirects::unparenthesized(argument).kind(),
                        "number" | "string" | "true" | "false" | "null"
                    )
                }))
}

fn receiver<'tree>(
    review: &Review<'tree, '_>,
    value: Node<'tree>,
    used_method: Option<&str>,
    writes: &BindingWrites<'_>,
    fuel: usize,
) -> Option<Proven<'tree>> {
    let fuel = fuel.checked_sub(1)?;
    let value = redirects::unparenthesized(value);
    match value.kind() {
        "await_expression" => {
            let inner = string_flow::meaningful_children(value).next()?;
            let mut resolved = receiver(review, inner, used_method, writes, fuel)?;
            resolved.pending = false;
            Some(resolved)
        }
        "as_expression" | "satisfies_expression" | "non_null_expression" => {
            let inner = string_flow::meaningful_children(value).next()?;
            receiver(review, inner, used_method, writes, fuel)
        }
        "identifier" => {
            let binding = review.calls.unique_reference_binding(value)?;
            if writes.member_changed(binding, |member| used_method == Some(member)) {
                return None;
            }
            let initializer =
                if used_method.is_some_and(|member| member.bytes().all(|c| c.is_ascii_digit())) {
                    // An array alias can be mutated by calls such as splice without a direct assignment.
                    review
                        .calls
                        .unescaped_const_initializer(value, value.parent()?)?
                } else {
                    review.calls.stable_initializer(value, writes)?
                };
            receiver(review, initializer, used_method, writes, fuel)
        }
        "subscript_expression" => {
            let index = value.child_by_field_name("index")?;
            if index.kind() != "number" || text(index, review.source).parse::<usize>().is_err() {
                return None;
            }
            let mut collection = receiver(
                review,
                value.child_by_field_name("object")?,
                Some(text(index, review.source)),
                writes,
                fuel,
            )?;
            if collection.pending {
                return None;
            }
            collection.object = match collection.object {
                Object::Contexts => Object::Context,
                Object::Pages => Object::Page,
                Object::Frames => Object::Frame,
                _ => return None,
            };
            Some(collection)
        }
        "call_expression" => {
            if let Some(factory) = start(review, value, writes, fuel) {
                return Some(factory);
            }
            let target = redirects::unparenthesized(value.child_by_field_name("function")?);
            let (parent, Some(method)) = review.access(target)? else {
                return None;
            };
            let parent = receiver(review, parent, Some(method), writes, fuel)?;
            if parent.pending {
                return None;
            }
            let (object, pending) = match (parent.library, parent.object, method) {
                (
                    Library::Playwright | Library::Puppeteer,
                    Object::Browser | Object::Context,
                    "newPage",
                )
                | (Library::Phantom, Object::Browser, "createPage") => (Object::Page, true),
                (Library::Playwright, Object::Browser, "newContext")
                | (Library::Puppeteer, Object::Browser, "createBrowserContext") => {
                    (Object::Context, true)
                }
                (Library::Puppeteer, Object::Browser, "defaultBrowserContext") => {
                    (Object::Context, false)
                }
                (Library::Playwright, Object::Browser, "contexts")
                | (Library::Puppeteer, Object::Browser, "browserContexts") => {
                    (Object::Contexts, false)
                }
                (Library::Playwright, Object::Page, "context")
                | (Library::Puppeteer, Object::Page, "browserContext") => (Object::Context, false),
                (Library::Playwright | Library::Puppeteer, Object::Page, "mainFrame")
                | (Library::Playwright, Object::Page, "frame") => (Object::Frame, false),
                (Library::Puppeteer, Object::Page, "waitForFrame") => (Object::Frame, true),
                (Library::Playwright | Library::Puppeteer, Object::Page, "frames")
                | (Library::Playwright | Library::Puppeteer, Object::Frame, "childFrames") => {
                    (Object::Frames, false)
                }
                (Library::Playwright, Object::Context, "pages") => (Object::Pages, false),
                (Library::Puppeteer, Object::Browser | Object::Context, "pages") => {
                    (Object::Pages, true)
                }
                _ => return None,
            };
            Some(Proven {
                object,
                pending,
                ..parent
            })
        }
        _ => None,
    }
}

fn start<'tree>(
    review: &Review<'tree, '_>,
    call: Node<'tree>,
    writes: &BindingWrites<'_>,
    fuel: usize,
) -> Option<Proven<'tree>> {
    if review
        .calls
        .stable_api_method(call, PHANTOM, writes)
        .is_some_and(|(_, method)| method == "create")
        && !writes.namespace_member_changed(PHANTOM, |field| field == "create")
    {
        return Some(Proven {
            library: Library::Phantom,
            object: Object::Browser,
            pending: true,
            acquisition: call,
        });
    }
    if let Some((_, method @ ("launch" | "connect"))) =
        review.calls.stable_api_method(call, PUPPETEER, writes)
    {
        if !writes.namespace_member_changed(PUPPETEER, |field| field == method) {
            return Some(Proven {
                library: Library::Puppeteer,
                object: Object::Browser,
                pending: true,
                acquisition: call,
            });
        }
    }
    let target = redirects::unparenthesized(call.child_by_field_name("function")?);
    let (engine, Some(method)) = review.access(target)? else {
        return None;
    };
    let object = match method {
        "launch" | "connect" | "connectOverCDP" => Object::Browser,
        "launchPersistentContext" => Object::Context,
        _ => return None,
    };
    if !browser_type(review, engine, method, writes, fuel) {
        return None;
    }
    Some(Proven {
        library: Library::Playwright,
        object,
        pending: true,
        acquisition: call,
    })
}

fn browser_type<'tree>(
    review: &Review<'tree, '_>,
    mut node: Node<'tree>,
    operation: &str,
    writes: &BindingWrites<'_>,
    fuel: usize,
) -> bool {
    for _ in 0..fuel.min(12) {
        node = redirects::unparenthesized(node);
        if review
            .calls
            .unique_reference_binding(node)
            .is_some_and(|binding| writes.member_changed(binding, |member| member == operation))
        {
            return false;
        }
        let exported = review
            .calls
            .resolve_reference(node, PLAYWRIGHT)
            .or_else(|| {
                let (namespace, Some(name)) = review.access(node)? else {
                    return None;
                };
                Some((
                    review
                        .calls
                        .stable_namespace(namespace, PLAYWRIGHT, name, writes)?,
                    name,
                ))
            });
        if let Some((_, name @ ("chromium" | "firefox" | "webkit"))) = exported {
            return (operation != "connectOverCDP" || name == "chromium")
                && !writes.namespace_member_changed(PLAYWRIGHT, |member| member == name)
                && !writes.export_member_changed(PLAYWRIGHT, name, |member| member == operation);
        }
        let Some(initializer) = review.calls.stable_initializer(node, writes) else {
            return false;
        };
        node = initializer;
    }
    false
}
