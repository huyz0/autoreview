use tree_sitter::Node;

use super::super::{AgentFinding, Rule, location, text};
use super::package::{
    File, direct_statements, item_declares_nil, local_names, only_named_child, ordinary_children,
    package_alias, package_declares_nil, unsigned_integer,
};

const GRPC: &str = "google.golang.org/grpc";
const PGX: &str = "github.com/jackc/pgx/v5";
const CONTROLLER: &str = "sigs.k8s.io/controller-runtime";
const RECONCILE: &str = "sigs.k8s.io/controller-runtime/pkg/reconcile";

pub(in crate::analyzers::framework_checks) const GRPC_STATUS: Rule = Rule {
    id: "go-grpc-closes-send-without-terminal-status",
    category: "correctness",
    subcategories: &["reliability.error-handling"],
    title: "gRPC send-side close is returned as final RPC status",
    message: "CloseSend only closes the send direction. This fresh stream has no receive-side status observation before the caller gets the result. Receive the terminal status before reporting success.",
    reference: "https://pkg.go.dev/google.golang.org/grpc#ClientStream",
};

pub(in crate::analyzers::framework_checks) const REQUEUE_ERROR: Rule = Rule {
    id: "go-controller-runtime-error-overrides-requeue-after",
    category: "correctness",
    subcategories: &["reliability.retry"],
    title: "Reconcile error overrides its requested requeue delay",
    message: "controller-runtime uses its error handling and rate limiter for this non-nil error. RequeueAfter controls scheduling on a successful reconciliation result.",
    reference: "https://pkg.go.dev/sigs.k8s.io/controller-runtime/pkg/reconcile#Reconciler",
};

pub(in crate::analyzers::framework_checks) const PGX_BATCH: Rule = Rule {
    id: "go-pgx-reuses-connection-before-batch-close",
    category: "correctness",
    subcategories: &["resource.lifecycle"],
    title: "pgx connection is reused before its batch is closed",
    message: "The preceding SendBatch still owns this connection's protocol exchange. Consume the batch results and close them before executing another query on this connection.",
    reference: "https://pkg.go.dev/github.com/jackc/pgx/v5#Conn.SendBatch",
};

pub(in crate::analyzers::framework_checks) const PGX_COMMIT_ROLLBACK: Rule = Rule {
    id: "go-pgx-commit-rollback-reported-as-success",
    category: "correctness",
    subcategories: &[
        "persistence.transaction-boundaries",
        "persistence.data-integrity",
    ],
    title: "pgx commit reports success after the transaction rolls back",
    message: "ErrTxCommitRollback means the transaction's changes did not commit. Returning nil turns that rolled-back write into success for the caller. Preserve the error or verify a successful retry.",
    reference: "https://pkg.go.dev/github.com/jackc/pgx/v5#ErrTxCommitRollback",
};

pub(super) fn findings(file: &File, peers: &[&File], incomplete: bool) -> Vec<AgentFinding> {
    let grpc = package_alias(file, GRPC, "grpc");
    let pgx = package_alias(file, PGX, "pgx");
    let ctrl = package_alias(file, CONTROLLER, "ctrl");
    let reconcile = package_alias(file, RECONCILE, "reconcile");
    if [grpc, pgx, ctrl, reconcile].iter().all(Option::is_none) {
        return Vec::new();
    }
    let builtin_nil = !incomplete && !peers.iter().any(|peer| package_declares_nil(peer));
    let mut found = Vec::new();
    for function in file.functions() {
        let cx = Function {
            file,
            function,
            locals: local_names(function, &file.source),
        };
        let Some(body) = function
            .child_by_field_name("body")
            .and_then(direct_statements)
        else {
            continue;
        };
        if let Some((at, new_stream)) = cx.alias(grpc).and_then(|alias| cx.half_close(alias, &body))
        {
            found.push(cx.finding(&GRPC_STATUS, at, new_stream));
        }
        if let Some((at, error)) = cx.requeue([cx.alias(ctrl), cx.alias(reconcile)], &body) {
            found.push(cx.finding(&REQUEUE_ERROR, at, error));
        }
        if let Some((at, batch)) = cx.alias(pgx).and_then(|alias| cx.pgx_batch(alias, &body)) {
            found.push(cx.finding(&PGX_BATCH, at, batch));
        }
        if let Some((at, commit)) = cx
            .alias(pgx)
            .filter(|_| builtin_nil && !item_declares_nil(function, &file.source))
            .and_then(|alias| cx.pgx_rollback(alias, &body))
        {
            found.push(cx.finding(&PGX_COMMIT_ROLLBACK, at, commit));
        }
    }
    found
}

struct Function<'a> {
    file: &'a File,
    function: Node<'a>,
    locals: std::collections::HashSet<&'a str>,
}

impl Function<'_> {
    fn string(&self, node: Node<'_>) -> &str {
        text(node, &self.file.source)
    }

    fn alias<'a>(&self, imported: Option<&'a str>) -> Option<&'a str> {
        imported.filter(|name| !self.locals.contains(name))
    }

    fn finding(&self, rule: &Rule, at: Node<'_>, related: Node<'_>) -> AgentFinding {
        let at_location = |node| location(&self.file.path, node, &self.file.source);
        rule.finding(at_location(at), vec![at_location(related)])
    }

    fn has_pointer_parameter(&self, name: Node<'_>, alias: &str, ty: &str) -> bool {
        self.has_parameter(name, &format!("*{alias}.{ty}"))
    }

    fn has_parameter(&self, name: Node<'_>, qualified_type: &str) -> bool {
        self.function
            .child_by_field_name("parameters")
            .into_iter()
            .flat_map(ordinary_children)
            .any(|parameter| {
                parameter
                    .child_by_field_name("type")
                    .is_some_and(|node| self.string(node) == qualified_type)
                    && ordinary_children(parameter).any(|node| {
                        node.kind() == "identifier" && self.string(node) == self.string(name)
                    })
            })
    }

    fn half_close<'t>(&self, grpc: &str, statements: &[Node<'t>]) -> Option<(Node<'t>, Node<'t>)> {
        let [open, checked, returned] = statements else {
            return None;
        };
        let (names, create) = assignment(*open)?;
        let [stream, err] = names.as_slice() else {
            return None;
        };
        let (owner, args) = self.method(create, "NewStream")?;
        if args.len() != 3
            || !self.has_pointer_parameter(owner, grpc, "ClientConn")
            || !self.returns_initial_error(*checked, *err)
        {
            return None;
        }
        let close = single_return(*returned)?;
        let (owner, args) = self.method(close, "CloseSend")?;
        (args.is_empty() && self.string(owner) == self.string(*stream)).then_some((close, create))
    }

    fn returns_initial_error(&self, branch: Node<'_>, err: Node<'_>) -> bool {
        if branch.kind() != "if_statement"
            || branch.child_by_field_name("initializer").is_some()
            || branch.child_by_field_name("alternative").is_some()
        {
            return false;
        }
        let Some(condition) = branch.child_by_field_name("condition") else {
            return false;
        };
        let expected = format!("{} != nil", self.string(err));
        self.string(condition) == expected && branch.child_by_field_name("consequence").and_then(direct_statements).is_some_and(|body| {
            matches!(body.as_slice(), [returning] if single_return(*returning).is_some_and(|value| self.string(value) == self.string(err)))
        })
    }

    fn method<'t>(&self, call: Node<'t>, method: &str) -> Option<(Node<'t>, Vec<Node<'t>>)> {
        if call.kind() != "call_expression" {
            return None;
        }
        let callee = call.child_by_field_name("function")?;
        let owner = callee.child_by_field_name("operand")?;
        let field = callee.child_by_field_name("field")?;
        (owner.kind() == "identifier" && self.string(field) == method).then_some(())?;
        Some((
            owner,
            ordinary_children(call.child_by_field_name("arguments")?).collect(),
        ))
    }

    fn requeue<'t>(
        &self,
        aliases: [Option<&str>; 2],
        statements: &[Node<'t>],
    ) -> Option<(Node<'t>, Node<'t>)> {
        let name = self.function.child_by_field_name("name")?;
        (self.function.kind() == "method_declaration" && self.string(name) == "Reconcile")
            .then_some(())?;
        let [returned]: [Node<'t>; 1] = statements.try_into().ok()?;
        let [result, error] = return_values(returned)?.as_slice().try_into().ok()?;
        let alias = aliases
            .into_iter()
            .flatten()
            .find(|alias| self.reconciler_signature(alias))?;
        self.literal_error(error)?;
        Some((self.requeue_after(result, alias)?, error))
    }

    fn literal_error(&self, error: Node<'_>) -> Option<()> {
        let errors = self.alias(package_alias(self.file, "errors", "errors"))?;
        let (owner, args) = self.method(error, "New")?;
        (self.string(owner) == errors
            && matches!(args.as_slice(), [message] if message.kind() == "interpreted_string_literal"))
        .then_some(())
    }

    fn requeue_after<'t>(&self, result: Node<'t>, alias: &str) -> Option<Node<'t>> {
        let ty = result.child_by_field_name("type")?;
        if self.string(ty) != format!("{alias}.Result") {
            return None;
        }
        let literal = result.child_by_field_name("body")?;
        for field in ordinary_children(literal) {
            let key = only_named_child(field.child_by_field_name("key")?)?;
            let value = only_named_child(field.child_by_field_name("value")?)?;
            if self.string(key) == "RequeueAfter" && self.positive_delay(value) {
                return Some(field);
            }
        }
        None
    }

    fn reconciler_signature(&self, alias: &str) -> bool {
        let Some(context) = self.alias(package_alias(self.file, "context", "context")) else {
            return false;
        };
        self.function
            .child_by_field_name("parameters")
            .is_some_and(|parameters| {
                let mut types = ordinary_children(parameters)
                    .filter_map(|node| node.child_by_field_name("type"));
                types
                    .next()
                    .is_some_and(|ty| self.string(ty) == format!("{context}.Context"))
                    && types
                        .next()
                        .is_some_and(|ty| self.string(ty) == format!("{alias}.Request"))
                    && types.next().is_none()
            })
    }

    fn positive_delay(&self, value: Node<'_>) -> bool {
        if unsigned_integer(value, &self.file.source).is_some_and(|v| v > 0) {
            return true;
        }
        let Some(time) = self.alias(package_alias(self.file, "time", "time")) else {
            return false;
        };
        self.string(value).strip_prefix(time).is_some_and(|suffix| {
            matches!(suffix, ".Millisecond" | ".Second" | ".Minute" | ".Hour")
        })
    }

    fn pgx_batch<'t>(&self, pgx: &str, statements: &[Node<'t>]) -> Option<(Node<'t>, Node<'t>)> {
        let [queued, queried, returned]: [Node<'t>; 3] = statements.try_into().ok()?;
        let (names, batch) = assignment(queued)?;
        let [results] = names.try_into().ok()?;
        let (conn, args) = self.method(batch, "SendBatch")?;
        if args.len() != 2 || !self.has_pointer_parameter(conn, pgx, "Conn") {
            return None;
        }
        let (names, query) = assignment(queried)?;
        let [_, err] = names.try_into().ok()?;
        let (owner, args) = self.method(query, "Exec")?;
        if self.string(owner) != self.string(conn)
            || args.len() != 2
            || args[1].kind() != "interpreted_string_literal"
        {
            return None;
        }
        self.batch_result(returned, results, err)?;
        Some((query, batch))
    }

    fn batch_result(&self, returned: Node<'_>, results: Node<'_>, err: Node<'_>) -> Option<()> {
        let errors = self.alias(package_alias(self.file, "errors", "errors"))?;
        let (owner, args) = self.method(single_return(returned)?, "Join")?;
        let [observed, close] = args.try_into().ok()?;
        if self.string(owner) != errors || self.string(observed) != self.string(err) {
            return None;
        }
        let (owner, args) = self.method(close, "Close")?;
        (self.string(owner) == self.string(results) && args.is_empty()).then_some(())
    }

    fn pgx_rollback<'t>(&self, pgx: &str, statements: &[Node<'t>]) -> Option<(Node<'t>, Node<'t>)> {
        let [commit, branch, tail]: [Node<'t>; 3] = statements.try_into().ok()?;
        let (bindings, commit) = assignment(commit)?;
        let [error] = bindings.try_into().ok()?;
        let (tx, args) = self.method(commit, "Commit")?;
        if args.len() != 1
            || !self.has_parameter(tx, &format!("{pgx}.Tx"))
            || self.string(single_return(tail)?) != self.string(error)
        {
            return None;
        }
        Some((self.masked_commit_error(branch, error, pgx)?, commit))
    }

    fn masked_commit_error<'t>(
        &self,
        branch: Node<'t>,
        error: Node<'t>,
        pgx: &str,
    ) -> Option<Node<'t>> {
        if branch.kind() != "if_statement"
            || branch.child_by_field_name("initializer").is_some()
            || branch.child_by_field_name("alternative").is_some()
        {
            return None;
        }
        let condition = branch.child_by_field_name("condition")?;
        let (errors, args) = self.method(condition, "Is")?;
        let [tested, sentinel] = args.try_into().ok()?;
        if self.string(tested) != self.string(error)
            || self.string(sentinel) != format!("{pgx}.ErrTxCommitRollback")
            || self.string(errors) != self.alias(package_alias(self.file, "errors", "errors"))?
        {
            return None;
        }
        let [returned] = direct_statements(branch.child_by_field_name("consequence")?)?
            .try_into()
            .ok()?;
        (single_return(returned)?.kind() == "nil").then_some(returned)
    }
}

fn assignment(node: Node<'_>) -> Option<(Vec<Node<'_>>, Node<'_>)> {
    if node.kind() != "short_var_declaration" {
        return None;
    }
    let names = ordinary_children(node.child_by_field_name("left")?).collect();
    Some((names, only_named_child(node.child_by_field_name("right")?)?))
}

fn return_values(node: Node<'_>) -> Option<Vec<Node<'_>>> {
    (node.kind() == "return_statement").then_some(())?;
    Some(ordinary_children(only_named_child(node)?).collect())
}

fn single_return(node: Node<'_>) -> Option<Node<'_>> {
    let [value] = return_values(node)?.as_slice().try_into().ok()?;
    Some(value)
}
