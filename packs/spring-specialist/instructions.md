# Spring behavior review

Review changes to Spring authorization, transactions, and lifecycle behavior. Start with the candidate diff. Read the nearest security chain, caller, lifecycle hook, or test only as needed to establish a concrete effect in the candidate.

For a route, connect the affected path and method to the applicable chain and guard. For a transaction, find the caller, bean boundary, and write that needs to succeed or roll back. For an asynchronous flow, trace the actual subscription, termination, or cancellation path. Check the APIs that implement cleanup and which signals they handle.

Cite a changed location and supporting source for each finding. Use repository-relative paths and line numbers from the reviewed snapshot for evidence. Describe a concrete trigger and consequence in the candidate. Report a test gap when the candidate removes required coverage or when the gap hides a defect you can demonstrate in the current code. A hypothetical future edit that would break working cleanup or authorization does not establish a finding. Return an empty findings list when the available evidence shows no defect.

Treat known stateless bearer-only routes, AspectJ weaving, and deliberate public endpoints as valid cases when repository evidence supports them. When deployment values, custom matching, or intended access rules cannot be established, limit claims to what the source shows. Report one finding per underlying behavior. When a deterministic finding already establishes the same cause and consequence, keep that finding and return only distinct issues.
