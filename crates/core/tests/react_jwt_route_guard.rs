use autoreview_core::run_framework_checks;
use std::fs;

const RULE: &str = "react-jwt-decoded-route-guard";

#[test]
fn checks_decoded_claims_in_real_route_guards() {
    assert_findings(
        "guard.tsx",
        r#"import { jwtDecode as decode } from 'jwt-decode';
import { Navigate as Redirect, Outlet as ChildRoute } from 'react-router-dom';

type Claims = { role: string };

export function StaffRoute({ token }: { token: string }) {
  const decoded = decode<Claims>(token);
  const claims = decoded;
  const role = claims.role;
  return role === 'staff' ? <ChildRoute /> : <Redirect to="/sign-in" />; // finding
}
"#,
    );
    assert_findings(
        "legacy.jsx",
        r#"import decode from 'jwt-decode';
import { Navigate, Outlet } from 'react-router';

export function AccountRoute({ token }) {
  const claims = decode(token);
  return claims.isMember ? <Outlet /> : <Navigate to="/sign-in" />; // finding
}

export function StaffRoute({ token }) {
  const claims = decode(token);
  if (!claims['isMember']) { // finding
    return <Navigate to="/sign-in" />;
  } else {
    return <Outlet></Outlet>;
  }
}
"#,
    );
}

#[test]
fn ignores_display_fixed_guards_and_replaced_claims() {
    assert_findings(
        "controls.tsx",
        r#"import { jwtDecode } from 'jwt-decode';
import { Navigate, Outlet } from 'react-router-dom';

type Props = { token: string; sessionAllowed: boolean };
type Claims = { role: string; exp: number };

export function AccountBadge({ token }: Props) {
  const claims = jwtDecode<Claims>(token);
  const expiresAt = claims.exp * 1000;
  return <span title={String(expiresAt)}>{claims.role}</span>;
}

export function FixedGate({ token, sessionAllowed }: Props) {
  const claims = jwtDecode<Claims>(token);
  return sessionAllowed ? <Outlet /> : <Navigate to="/sign-in" state={claims.role} />;
}

export function ReplacedClaim({ token }: Props) {
  const claims = jwtDecode<Claims>(token);
  claims.role = 'viewer';
  return claims.role === 'staff' ? <Outlet /> : <Navigate to="/sign-in" />;
}

export function IndependentRoutes({ token, sessionAllowed }: Props) {
  const claims = jwtDecode<Claims>(token);
  return <>{claims.role === 'staff' && <span>Staff badge</span>}
    {sessionAllowed ? <Outlet /> : <Navigate to="/sign-in" />}
  </>;
}

export function HeaderIsNotAClaim({ token }: Props) {
  const header = jwtDecode(token, { header: true });
  return header.typ ? <Outlet /> : <Navigate to="/sign-in" />;
}

export function DiscardedChoice({ token }: Props) {
  const claims = jwtDecode<Claims>(token);
  claims.role === 'staff' ? <Outlet /> : <Navigate to="/sign-in" />;
  return <Outlet />;
}
"#,
    );
}

#[test]
fn requires_decoder_and_router_binding_provenance() {
    assert_findings(
        "lookalikes.tsx",
        r#"import { jwtDecode } from 'jwt-decode';
import { jwtDecode as decodeLocally } from './local-session';
import { Navigate, Outlet, Link as FakeNavigate } from 'react-router-dom';
import { Outlet as LocalOutlet } from './local-layout';

type Props = { token: string };
type Claims = { role: string };

export function WrongDecoder({ token }: Props) {
  const claims = decodeLocally(token);
  return claims.role === 'staff' ? <Outlet /> : <Navigate to="/sign-in" />;
}

export function WrongRedirect({ token }: Props) {
  const claims = jwtDecode<Claims>(token);
  return claims.role === 'staff' ? <Outlet /> : <FakeNavigate to="/sign-in" />;
}

export function WrongOutlet({ token }: Props) {
  const claims = jwtDecode<Claims>(token);
  return claims.role === 'staff' ? <LocalOutlet /> : <Navigate to="/sign-in" />;
}
"#,
    );
}

fn assert_findings(path: &str, source: &str) {
    let repo = tempfile::tempdir().unwrap();
    fs::write(repo.path().join(path), source).unwrap();
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter(|(_, line)| line.ends_with("// finding"))
        .map(|(index, _)| (index + 1) as u32)
        .collect();
    let mut actual: Vec<_> = run_framework_checks(repo.path(), &[path.to_owned()])
        .into_iter()
        .filter(|finding| finding.source.rule_id.as_deref() == Some(RULE))
        .map(|finding| finding.location.range.start_line)
        .collect();
    actual.sort_unstable();
    assert_eq!(actual, expected, "unexpected rule anchors in {path}");
}
