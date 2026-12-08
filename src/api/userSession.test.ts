import assert from 'node:assert/strict';
import { it } from 'node:test';
import { getUserSessionSnapshot, hasPermission, setUserSessionStatus } from './userSession';

it('uses server permissions for read-only, custom and admin accounts', () => {
  setUserSessionStatus({ authenticated: true, user: null, permissions: ['read'] });
  assert.equal(hasPermission('actions.execute'), false);
  assert.equal(hasPermission('read'), true);
  setUserSessionStatus({ authenticated: true, user: null, permissions: ['read', 'inventory.manage'] });
  assert.equal(hasPermission('inventory.manage'), true);
  assert.equal(hasPermission('users.manage'), false);
  setUserSessionStatus({ authenticated: false, user: null, permissions: [] });
  assert.equal(hasPermission('read'), false);
  assert.equal(getUserSessionSnapshot().ready, true);
});
