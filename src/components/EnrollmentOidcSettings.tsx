import { useCallback, useEffect, useRef, useState } from 'react';
import { KeyRound, LoaderCircle, RefreshCw } from 'lucide-react';
import { appopsClient } from '@/api/appopsClient';
import { useUserSession } from '@/hooks/useUserSession';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Button } from '@/components/ui/button';
import { formatOperatorError } from '@/lib/operatorError';
import type { EnrollmentOidcProfile } from '@/types/appops';

const emptyProfile: EnrollmentOidcProfile = {
  issuer: '', authorization_flow: '', invalidation_flow: '', openid_mapping: '',
  email_mapping: '', profile_mapping: '', roles_mapping: '', signing_key: '',
  administrator_group: 'Administrator', support_agent_group: 'SupportAgent', read_only_group: 'ReadOnly',
};
const fields = [
  ['issuer', 'Authentik HTTPS-origin'], ['authorization_flow', 'Authorization flow ID'],
  ['invalidation_flow', 'Invalidation flow ID'], ['openid_mapping', 'OpenID mapping ID'],
  ['email_mapping', 'Email mapping ID'], ['profile_mapping', 'Identity-only profile mapping ID'],
  ['roles_mapping', 'Begrensde roles mapping ID'], ['signing_key', 'RSA signing key ID'],
] as const;

export const EnrollmentOidcSettings = () => {
  const session = useUserSession();
  const canManage = session.ready && session.authenticated && session.user?.role === 'admin' && session.permissions.includes('settings.manage');
  const [draft, setDraft] = useState<EnrollmentOidcProfile>(emptyProfile);
  const [configured, setConfigured] = useState(false);
  const [loaded, setLoaded] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const sequence = useRef(0);
  const load = useCallback(async () => {
    if (!canManage) return;
    const request = ++sequence.current;
    setBusy(true); setError(''); setLoaded(false); setNotice('');
    try {
      const status = await appopsClient.getEnrollmentOidcProfile();
      if (request !== sequence.current) return;
      setDraft(status.profile ?? { ...emptyProfile, issuer: status.issuerOrigin ?? '' }); setConfigured(status.configured); setLoaded(true);
    } catch (failure) {
      if (request === sequence.current) setError(formatOperatorError(failure, 'OIDC-rootprofiel laden mislukt.'));
    } finally { if (request === sequence.current) setBusy(false); }
  }, [canManage]);
  const invalidate = useCallback(() => { sequence.current++; }, []);
  useEffect(() => { void load(); return invalidate; }, [load, invalidate]);
  const save = async () => {
    if (!canManage || !loaded || busy) return;
    const request = ++sequence.current;
    setBusy(true); setError(''); setNotice('');
    try {
      const status = await appopsClient.updateEnrollmentOidcProfile(draft);
      if (request !== sequence.current) return;
      setDraft(status.profile ?? emptyProfile); setConfigured(status.configured);
      setNotice('Bestaande Authentik-templates geverifieerd en het rootprofiel opgeslagen.');
    } catch (failure) {
      if (request === sequence.current) setError(formatOperatorError(failure, 'OIDC-rootprofiel opslaan mislukt.'));
    } finally { if (request === sequence.current) setBusy(false); }
  };
  if (!canManage) return null;
  return <Card className="mb-5 border-slate-700 bg-slate-900/50">
    <CardHeader><CardTitle className="flex items-center gap-2 text-sm"><KeyRound className="h-4 w-4" /> Authenticatie voor nieuwe deploymentdoelen</CardTitle></CardHeader>
    <CardContent className="space-y-4">
      <p className="text-sm text-slate-400">Koppel bestaande Authentik-templates voor native OIDC. Rollen: Administrator, SupportAgent en ReadOnly. Nieuwe applicaties krijgen bij enrollment een eigen client en secret.</p>
      <p className="text-sm">Rootprofiel: {configured ? 'gekoppeld' : 'niet gekoppeld'}. De actuele deployment-readiness controleert de tenant opnieuw.</p>
      {error && <p role="alert" className="text-sm text-red-300">{error}</p>}
      {notice && <p role="status" className="text-sm text-emerald-300">{notice}</p>}
      <div className="grid gap-4 md:grid-cols-2">{fields.map(([field, label]) => <div key={field} className="space-y-2">
        <Label htmlFor={`enrollment-oidc-${field}`}>{label}</Label>
        <Input id={`enrollment-oidc-${field}`} value={draft[field]} disabled={busy || !loaded}
          onChange={event => setDraft(current => ({ ...current, [field]: event.target.value.trim() }))} />
      </div>)}</div>
      <div className="flex gap-2">
        <Button type="button" variant="outline" disabled={busy} onClick={() => void load()}><RefreshCw className="mr-2 h-4 w-4" />Vernieuwen</Button>
        <Button type="button" disabled={busy || !loaded || fields.some(([field]) => !draft[field])} onClick={() => void save()}>
          {busy && <LoaderCircle className="mr-2 h-4 w-4 animate-spin" />}Verifiëren en opslaan
        </Button>
      </div>
    </CardContent>
  </Card>;
};
