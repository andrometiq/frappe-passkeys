// passkey_enforcement_admin.test.js — pure view-model for the User-form Passkeys
// section's admin enforcement-recovery controls (one-click exemption + grace reset).
//
// No bench / no DOM: these exercise the pure functions shouldShowEnforcementAdmin
// (passkey_manage_common.bundle.js) and enforcementAdminViewModel (user_passkeys.js, the
// User form's script), exactly like the sibling nudge/enforcement view-model tests.
//
//   node --test passkeys/tests/js

const test = require("node:test");
const assert = require("node:assert");

const M = require("../../public/js/passkey_manage_common.bundle.js");
global.frappe = { ui: { form: { on() {} } } }; // the form script registers its handlers on load
const U = require("../../public/js/user_passkeys.js");
delete global.frappe;

test("shouldShowEnforcementAdmin only while the site is enforcing", () => {
	assert.equal(M.shouldShowEnforcementAdmin({ enforcement: { enforcing: true } }), true);
	assert.equal(M.shouldShowEnforcementAdmin({ enforcement: { enforcing: false } }), false);
	assert.equal(M.shouldShowEnforcementAdmin({ enforcement: { effective: "nudge" } }), false);
	assert.equal(M.shouldShowEnforcementAdmin({}), false);
	assert.equal(M.shouldShowEnforcementAdmin(null), false);
});

test("enforcementAdminViewModel: in-scope, no passkey, grace spent", () => {
	const vm = U.enforcementAdminViewModel({
		exempt: false, in_scope: true,
		credential_count: 0, grace_used: 2, grace_total: 3, grace_remaining: 1,
	});
	assert.equal(vm.exempt, false);
	assert.equal(vm.exemptButtonKey, "enforceAdminExempt"); // offers to exempt
	assert.equal(vm.nextExemptValue, true);
	assert.equal(vm.resetDisabled, false); // grace was spent → reset is live
	assert.deepEqual(vm.indicator, { color: "orange", textKey: "enforceAdminStateEnforced" });
});

test("enforcementAdminViewModel: exempt user flips the button + indicator", () => {
	const vm = U.enforcementAdminViewModel({
		exempt: true, in_scope: false,
		credential_count: 0, grace_used: 0, grace_total: 3, grace_remaining: 3,
	});
	assert.equal(vm.exemptButtonKey, "enforceAdminUnexempt"); // offers to remove exemption
	assert.equal(vm.nextExemptValue, false);
	assert.equal(vm.resetDisabled, true); // nothing spent → reset disabled
	assert.equal(vm.indicator.color, "green");
	assert.equal(vm.indicator.textKey, "enforceAdminStateExempt");
});

test("enforcementAdminViewModel: in scope but already enrolled reads as satisfied", () => {
	const vm = U.enforcementAdminViewModel({
		exempt: false, in_scope: true,
		credential_count: 2, grace_used: 0, grace_total: 3, grace_remaining: 3,
	});
	assert.deepEqual(vm.indicator, { color: "green", textKey: "enforceAdminStateSatisfied" });
});

test("enforcementAdminViewModel: out-of-scope user reads as not-in-scope", () => {
	const vm = U.enforcementAdminViewModel({
		exempt: false, in_scope: false,
		credential_count: 0, grace_used: 0, grace_total: 3, grace_remaining: 3,
	});
	assert.deepEqual(vm.indicator, { color: "gray", textKey: "enforceAdminStateNotScope" });
});

test("enforcementAdminViewModel coerces string/absent numerics", () => {
	const vm = U.enforcementAdminViewModel({ exempt: false, in_scope: true, grace_used: "2", grace_total: "3" });
	assert.equal(vm.graceUsed, 2);
	assert.equal(vm.graceTotal, 3);
	assert.equal(vm.resetDisabled, false);
});
