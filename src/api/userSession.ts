import type { UserAuthSession, UserPermission } from '@/types/appops';

export const USER_SESSION_EVENT = 'appops:user-session';
export type UserSessionSnapshot = UserAuthSession & { ready: boolean };
let snapshot: UserSessionSnapshot = { ready: false, authenticated: false, user: null, permissions: [] };

export const setUserSessionStatus = (status: UserAuthSession): void => {
  snapshot = { ready: true, ...status };
  if (typeof document !== 'undefined') document.dispatchEvent(new CustomEvent(USER_SESSION_EVENT));
};
export const getUserSessionSnapshot = (): UserSessionSnapshot => snapshot;
export const hasPermission = (permission: UserPermission): boolean => snapshot.authenticated && snapshot.permissions.includes(permission);
