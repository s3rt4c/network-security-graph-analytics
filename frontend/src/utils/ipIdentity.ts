/**
 * An IP endpoint as the backend identifies it: the same address may exist in
 * several routing domains, so the address travels with its domain (and scoped
 * id, when a payload provides one).
 */
export interface IPIdentity {
  address: string;
  domain?: string;
  scopedId?: string;
}

export function toIdentity(
  address: string,
  domain?: string | null,
  scopedId?: string | null
): IPIdentity {
  return { address, domain: domain || undefined, scopedId: scopedId || undefined };
}

/** Callback arguments: the identity is only passed when it says more than the address. */
export function identityArgs(identity: IPIdentity): [address: string, identity?: IPIdentity] {
  return identity.domain ? [identity.address, identity] : [identity.address];
}

/** Identity encoded in a graph node id (`ip:<address>` or `ip:<domain>#<address>`). */
export function identityFromNodeId(nodeId: string): IPIdentity {
  const value = nodeId.replace(/^ip:/, '');
  const separator = value.indexOf('#');
  return separator < 0
    ? { address: value }
    : toIdentity(value.slice(separator + 1), value.slice(0, separator), value);
}

function canonicalAddress(address: string): string {
  const trimmed = address.trim();
  if (!trimmed.includes(':')) return trimmed;
  try {
    return new URL(`http://[${trimmed}]`).hostname.slice(1, -1);
  } catch {
    return trimmed.toLowerCase();
  }
}

/** Compare addresses across IPv6 spellings (the backend answers in canonical form). */
export function sameAddress(a: string, b: string): boolean {
  return canonicalAddress(a) === canonicalAddress(b);
}
