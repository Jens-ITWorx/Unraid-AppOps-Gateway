import { useEffect, useState } from 'react';
import { appopsClient } from '@/api/appopsClient';
import { setUserSessionStatus } from '@/api/userSession';
import { usePermission, useUserSession } from '@/hooks/useUserSession';
import type { GatewayUser, IdentityProvider, PermissionDefinition, UserAccessUpdate } from '@/types/appops';
import { Button } from '@/components/ui/button';
import { showError, showSuccess } from '@/utils/toast';

export const UserAccessSettings = () => {
  const session = useUserSession();
  const canManageUsers = usePermission('users.manage');
  const [providers, setProviders] = useState<IdentityProvider[]>([]);
  const [users, setUsers] = useState<GatewayUser[]>([]);
  const [permissions, setPermissions] = useState<PermissionDefinition[]>([]);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState('');

  useEffect(() => {
    let active = true;
    appopsClient.getIdentityProviders().then(value => { if (active) setProviders(value); }).catch(() => { if (active) setError('Aanmeldproviders konden niet worden geladen.'); });
    if (canManageUsers) {
      Promise.all([appopsClient.getUsers(), appopsClient.getPermissionDefinitions()]).then(([accounts, catalog]) => {
        if (active) { setUsers(accounts); setPermissions(catalog); }
      }).catch(cause => { if (active) setError(cause instanceof Error ? cause.message : 'Gebruikers laden mislukt.'); });
    }
    return () => { active = false; };
  }, [canManageUsers]);

  const save = async (user: GatewayUser, update: UserAccessUpdate) => {
    setBusy(user.id);
    try {
      const saved = await appopsClient.updateUserAccess(user.id, update);
      setUsers(previous => previous.map(item => item.id === user.id ? saved : item));
      setUserSessionStatus(await appopsClient.getUserSession());
      showSuccess('Gebruikersrechten opgeslagen. De wijziging geldt direct.');
    } catch (cause) { showError(cause instanceof Error ? cause.message : 'Opslaan mislukt.'); }
    finally { setBusy(null); }
  };

  const logout = async () => {
    setBusy('logout');
    try { setUserSessionStatus(await appopsClient.logout()); }
    catch (cause) { showError(cause instanceof Error ? cause.message : 'Afmelden mislukt.'); }
    finally { setBusy(null); }
  };

  return <div className="space-y-5">
    <div className="rounded-lg border border-blue-500/20 bg-blue-500/5 p-4">
      <p className="text-sm font-bold text-slate-100">Gebruikers en toegang</p>
      <p className="mt-2 text-sm text-slate-300">{session.user?.displayName || session.user?.email} · {session.user?.role === 'admin' ? 'Beheerder — alle bevoegdheden' : session.user?.role === 'read_only' ? 'Alleen lezen' : 'Toegang volgens jouw rechten'}</p>
      <p className="mt-1 text-xs text-slate-400">Nieuwe gebruikers starten met alleen leesrechten. Policies en goedkeuringen blijven gelden voor iedere gebruiker.</p>
      <div className="mt-3 flex flex-wrap gap-2">
        {providers.map(provider => <Button key={provider.id} size="sm" variant="outline" disabled={!provider.configured} onClick={() => appopsClient.signIn(provider.id)}>{provider.label}{!provider.configured ? ' · niet geconfigureerd' : ''}</Button>)}
        <Button size="sm" variant="outline" disabled={busy !== null} onClick={() => void logout()}>Afmelden</Button>
      </div>
      <p className="mt-2 text-xs text-slate-500">Bij toegang via een Authentik-proxy meld je ook af bij Authentik om automatische heraanmelding te beëindigen.</p>
    </div>
    {error && <p role="alert" className="text-sm text-rose-300">{error}</p>}
    {canManageUsers && <div className="space-y-4">
      <h3 className="text-sm font-bold text-slate-200">Gebruikersbeheer</h3>
      <p className="text-xs text-slate-400">Gebruikers verschijnen na hun eerste SSO-aanmelding. Kies een rol of stel bij Aangepast de toegestane bevoegdheden in.</p>
      {users.map(user => <UserAccessEditor key={`${user.id}:${user.role}:${user.enabled}:${user.permissions.join(',')}`} user={user} permissions={permissions} busy={busy !== null} onSave={update => void save(user, update)} />)}
    </div>}
  </div>;
};

const UserAccessEditor = ({ user, permissions, busy, onSave }: { user: GatewayUser; permissions: PermissionDefinition[]; busy: boolean; onSave: (update: UserAccessUpdate) => void }) => {
  const [draft, setDraft] = useState<UserAccessUpdate>({ role: user.role, enabled: user.enabled, permissions: user.permissions });
  return <fieldset disabled={busy} className="space-y-3 rounded-lg border border-slate-800 bg-slate-950 p-4">
    <legend className="px-1 text-sm font-semibold text-slate-100">{user.email || user.displayName}</legend>
    <p className="text-xs text-slate-500">{user.provider === 'entra' ? 'Microsoft Entra' : 'Authentik'} · {user.displayName}</p>
    <div className="flex flex-wrap items-center gap-4">
      <label className="text-sm text-slate-300">Rol <select value={draft.role} onChange={event => setDraft(previous => ({ ...previous, role: event.target.value as UserAccessUpdate['role'], permissions: [] }))} className="ml-2 rounded border border-slate-700 bg-slate-900 p-2">
        <option value="admin">Beheerder</option><option value="operator">Operator</option><option value="read_only">Alleen lezen</option><option value="custom">Aangepast</option>
      </select></label>
      <label className="flex items-center gap-2 text-sm text-slate-300"><input type="checkbox" checked={draft.enabled} onChange={event => setDraft(previous => ({ ...previous, enabled: event.target.checked }))} />Account actief</label>
    </div>
    {draft.role === 'custom' && <div className="grid gap-2 sm:grid-cols-2">{permissions.filter(permission => !['read', 'users.manage'].includes(permission.id)).map(permission => <label key={permission.id} className="flex items-center gap-2 text-xs text-slate-300">
      <input type="checkbox" checked={draft.permissions.includes(permission.id)} onChange={event => setDraft(previous => ({ ...previous, permissions: event.target.checked ? [...previous.permissions, permission.id] : previous.permissions.filter(item => item !== permission.id) }))} />{permission.label}
    </label>)}</div>}
    <Button size="sm" onClick={() => onSave(draft)}>Rechten opslaan</Button>
  </fieldset>;
};
