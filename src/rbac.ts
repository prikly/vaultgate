/**
 * Evaluates whether a set of granted RBAC scopes satisfies a required `action:resource` permission.
 * Supports global wildcard `*` and action/resource wildcards (`read:*`, `*:orders`).
 */
export function hasRequiredScope(grantedScopes: readonly string[], requiredScope: string): boolean {
  const [reqAction, reqResource] = requiredScope.split(":");
  if (!reqAction || !reqResource) {
    throw new Error(`Invalid scope format "${requiredScope}"; expected "action:resource"`);
  }

  for (const scope of grantedScopes) {
    if (scope === "*") return true;

    const [grantAction, grantResource] = scope.split(":");
    if (!grantAction || !grantResource) continue;

    const actionMatch = grantAction === "*" || grantAction === reqAction;
    const resourceMatch = grantResource === "*" || grantResource === reqResource;
    if (actionMatch && resourceMatch) return true;
  }

  return false;
}
