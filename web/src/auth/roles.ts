import type { Role, User } from '../api/types';

export const ROLE_RANK: Record<Role, number> = { viewer: 0, analyst: 1, responder: 2, admin: 3 };

/** UI hint only: the server is the source of truth and answers 403 when the role is not enough. */
export function hasRole(user: Pick<User, 'role'> | null | undefined, minimum: Role): boolean {
  if (!user) return false;
  const rank = ROLE_RANK[user.role];
  return rank !== undefined && rank >= ROLE_RANK[minimum];
}

export function isPlatformAdmin(user: Pick<User, 'is_platform_admin'> | null | undefined): boolean {
  return !!user?.is_platform_admin;
}
