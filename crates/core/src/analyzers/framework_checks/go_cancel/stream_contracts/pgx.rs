use tree_sitter::Node;

use super::{Function, Rule, assignment, direct_statements, package_alias, single_return};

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

impl Function<'_> {
    pub(super) fn pgx_batch<'t>(
        &self,
        pgx: &str,
        statements: &[Node<'t>],
    ) -> Option<(Node<'t>, Node<'t>)> {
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

    pub(super) fn pgx_rollback<'t>(
        &self,
        pgx: &str,
        statements: &[Node<'t>],
    ) -> Option<(Node<'t>, Node<'t>)> {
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
