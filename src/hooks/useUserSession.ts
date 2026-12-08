import { useSyncExternalStore } from 'react';
import { getUserSessionSnapshot, USER_SESSION_EVENT, type UserSessionSnapshot } from '@/api/userSession';
import type { UserPermission } from '@/types/appops';

const subscribe = (onChange: () => void): (() => void) => {
  document.addEventListener(USER_SESSION_EVENT, onChange);
  return () => document.removeEventListener(USER_SESSION_EVENT, onChange);
};
const serverSnapshot: UserSessionSnapshot = { ready: false, authenticated: false, user: null, permissions: [] };
export const useUserSession = (): UserSessionSnapshot => useSyncExternalStore(subscribe, getUserSessionSnapshot, () => serverSnapshot);
export const usePermission = (permission: UserPermission): boolean => {
  const session = useUserSession();
  return session.authenticated && session.permissions.includes(permission);
};
