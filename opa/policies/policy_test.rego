package sme_test

import data.sme.approval
import data.sme.document

alice := {"sub": "alice", "roles": ["user"], "tenant": "a", "acr": "pwd", "actor": null, "scope": []}

mgr := {"sub": "mai", "roles": ["manager"], "tenant": "a", "acr": "pwd", "actor": null, "scope": []}

admin := {"sub": "an", "roles": ["admin"], "tenant": "a", "acr": "pwd", "actor": null, "scope": []}

doc_a := {"owner": "alice", "tenant": "a", "state": "Submitted"}

doc_b := {"owner": "bob", "tenant": "b", "state": "Submitted"}

deleg(s) := object.union(s, {"actor": "approval-api", "scope": ["doc:update-state"]})

test_owner_reads if document.allow with input as {"subject": alice, "action": "read", "resource": doc_a}

test_cross_tenant_denied if not document.allow with input as {"subject": alice, "action": "read", "resource": doc_b}

test_manager_cross_tenant_denied if not document.allow with input as {"subject": mgr, "action": "read", "resource": doc_b}

test_other_user_same_tenant_denied if {
	not document.allow with input as {"subject": object.union(alice, {"sub": "x"}), "action": "read_pii", "resource": doc_a}
}

test_null_tenant_denied if {
	not document.allow with input as {"subject": object.union(alice, {"tenant": null}), "action": "read", "resource": object.union(doc_a, {"tenant": null})}
}

test_direct_state_change_denied if {
	not document.allow with input as {"subject": mgr, "action": "set_state:Approved", "resource": doc_a}
}

test_delegated_state_change if {
	document.allow with input as {"subject": deleg(mgr), "action": "set_state:Approved", "resource": doc_a}
}

test_delegated_token_cannot_read_pii if {
	not document.allow with input as {"subject": deleg(mgr), "action": "read_pii", "resource": doc_a}
}

test_user_cannot_approve if not approval.allow with input as {"subject": alice, "action": "approve", "resource": doc_a}

test_manager_approves if approval.allow with input as {"subject": mgr, "action": "approve", "resource": doc_a}

test_no_self_approval if {
	not approval.allow with input as {"subject": object.union(mgr, {"sub": "alice"}), "action": "approve", "resource": doc_a}
}

test_admin_needs_mfa if not approval.allow with input as {"subject": admin, "action": "reopen", "resource": doc_a}

test_admin_with_mfa if {
	approval.allow with input as {"subject": object.union(admin, {"acr": "mfa"}), "action": "reopen", "resource": doc_a}
}

test_user_creates if document.allow with input as {"subject": alice, "action": "create", "resource": {"owner": "alice", "tenant": "a", "state": "Draft"}}

test_admin_cannot_create if not document.allow with input as {"subject": admin, "action": "create", "resource": {"owner": "an", "tenant": "a", "state": "Draft"}}

test_cannot_delete_submitted if not document.allow with input as {"subject": alice, "action": "delete", "resource": doc_a}

test_owner_deletes_draft if document.allow with input as {"subject": alice, "action": "delete", "resource": object.union(doc_a, {"state": "Draft"})}

test_manager_cannot_delete if not document.allow with input as {"subject": mgr, "action": "delete", "resource": object.union(doc_a, {"state": "Draft"})}

test_admin_reads_meta_not_content if {
	d := object.union(doc_a, {"state": "Approved"})
	document.allow with input as {"subject": admin, "action": "read", "resource": d}
	not document.allow with input as {"subject": admin, "action": "read_file", "resource": d}
	not document.allow with input as {"subject": admin, "action": "read_pii", "resource": d}
}

test_file_cross_tenant_denied if not document.allow with input as {"subject": mgr, "action": "read_file", "resource": doc_b}
