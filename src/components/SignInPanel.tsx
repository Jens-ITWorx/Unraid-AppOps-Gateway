import { useEffect, useState } from 'react';
import { ArrowRight, Boxes, Check, KeyRound, Layers3, LoaderCircle, LockKeyhole, RefreshCw, Server, ShieldCheck } from 'lucide-react';
import { useSearchParams } from 'react-router-dom';
import { appopsClient } from '@/api/appopsClient';
import type { IdentityProvider } from '@/types/appops';
import './SignInPanel.css';

const loginMessages = new Map([
  ['expired', 'Je vorige aanmelding is verlopen of werd in een ander venster gestart. Probeer opnieuw.'],
  ['cancelled', 'De aanmelding is afgebroken. Kies hieronder hoe je wilt aanmelden.'],
  ['failed', 'De aanmelding kon niet worden voltooid. Probeer opnieuw of kies een andere aanmeldmethode.'],
]);

const MicrosoftMark = () => <svg width="20" height="20" viewBox="0 0 20 20" aria-hidden="true">
  <path fill="#f25022" d="M1 1h8.5v8.5H1z" /><path fill="#7fba00" d="M10.5 1H19v8.5h-8.5z" />
  <path fill="#00a4ef" d="M1 10.5h8.5V19H1z" /><path fill="#ffb900" d="M10.5 10.5H19V19h-8.5z" />
</svg>;

const GatewayIllustration = () => <div className="signin-network" aria-hidden="true">
  <div className="signin-network-orbit signin-network-orbit--outer" /><div className="signin-network-orbit" />
  <svg className="signin-network-lines" viewBox="0 0 480 250" fill="none">
    <path d="M90 70H155Q170 70 170 85V110Q170 125 190 125H240M390 65H315Q300 65 300 85V110Q300 125 280 125H240M90 195H155Q170 195 170 175V145Q170 125 190 125H240M390 185H315Q300 185 300 165V145Q300 125 280 125H240" />
    <circle cx="144" cy="70" r="3" /><circle cx="325" cy="185" r="3" />
  </svg>
  <div className="signin-network-core"><img src="/appops-icon.svg" width="64" height="64" alt="" /></div>
  <div className="signin-network-node signin-network-node--unraid"><Server size={17} />Unraid</div>
  <div className="signin-network-node signin-network-node--portainer"><Boxes size={17} />Portainer</div>
  <div className="signin-network-node signin-network-node--apps"><Layers3 size={17} />Applicaties</div>
  <div className="signin-network-node signin-network-node--policy"><ShieldCheck size={17} />Toegangsbeheer</div>
</div>;

export const SignInPanel = ({ checkingSession = false }: { checkingSession?: boolean }) => {
  const [searchParams] = useSearchParams();
  const [providers, setProviders] = useState<IdentityProvider[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [attempt, setAttempt] = useState(0);
  const [pending, setPending] = useState<IdentityProvider['id'] | null>(null);
  const loginMessage = loginMessages.get(searchParams.get('signin_error') || '');

  useEffect(() => {
    let active = true;
    appopsClient.getIdentityProviders().then(result => {
      if (active) { setProviders(result); setLoading(false); }
    }).catch(() => {
      if (active) { setError('We kunnen de aanmeldmethoden momenteel niet laden. Probeer het opnieuw.'); setLoading(false); }
    });
    return () => { active = false; };
  }, [attempt]);

  const retry = () => { setError(''); setLoading(true); setAttempt(previous => previous + 1); };
  const signIn = (provider: IdentityProvider['id']) => {
    setPending(provider);
    try { appopsClient.signIn(provider); }
    catch { setPending(null); setError('Doorsturen naar de aanmeldprovider is niet gelukt. Probeer opnieuw.'); }
  };
  const availableProviders = [...providers].sort((a, b) => Number(b.configured) - Number(a.configured) || Number(b.id === 'entra') - Number(a.id === 'entra'));
  const noProviders = !loading && !error && !providers.some(provider => provider.configured);

  return <div className="signin-page">
    <a href="#signin-main" className="app-skip-link">Ga naar aanmelden</a>
    <div className="signin-layout">
      <section className="signin-story" aria-label="AppOps Gateway">
        <a className="signin-brand" href="/" aria-label="AppOps Gateway startpagina">
          <img src="/appops-icon.svg" width="42" height="42" alt="" />
          <span>AppOps<span className="signin-brand-subtitle">GATEWAY BY ITWORX</span></span>
        </a>
        <div className="signin-story-content">
          <p className="signin-eyebrow"><span /> JOUW INFRASTRUCTUUR. JOUW OVERZICHT.</p>
          <h1>Grip op je apps.<br /><span>Rust in je beheer.</span></h1>
          <p className="signin-intro">Eén plek voor je infrastructuur, applicaties en dagelijkse operaties. Overzichtelijk, verbonden en onder jouw controle.</p>
          <GatewayIllustration />
          <div className="signin-principles"><span><Check size={14} />Persoonlijke accounts</span><span><Check size={14} />Toegang op maat</span><span><Check size={14} />Controle over elke actie</span></div>
        </div>
        <p className="signin-story-footer">Gebouwd voor de manier waarop jij beheert.</p>
      </section>
      <main id="signin-main" tabIndex={-1} className="signin-access">
        <div className="signin-access-content">
          <div className="signin-access-symbol"><LockKeyhole size={24} strokeWidth={1.6} aria-hidden="true" /></div>
          <p className="signin-eyebrow signin-eyebrow--muted">WELKOM BIJ APPOPS</p>
          <h2>Aanmelden bij je werkplek</h2>
          <p className="signin-access-intro">Gebruik je vertrouwde account om verder te gaan.</p>
          <div className="signin-provider-list" aria-busy={checkingSession || loading || pending !== null}>
            {checkingSession || loading ? <div className="signin-loading" role="status"><LoaderCircle size={20} className="signin-spinner" aria-hidden="true" />{checkingSession ? 'Je aanmelding controleren…' : 'Aanmeldmethoden laden…'}</div> : <>
              {loginMessage && <p className="signin-message" role="alert">{loginMessage}</p>}
              {!error && availableProviders.map((provider, index) => <button
                type="button" key={provider.id} onClick={() => signIn(provider.id)}
                disabled={!provider.configured || pending !== null}
                className={`signin-provider ${index === 0 && provider.configured ? 'signin-provider--primary' : ''}`}>
                <span className={`signin-provider-icon ${provider.id === 'authentik' ? 'signin-provider-icon--authentik' : ''}`}>
                  {pending === provider.id ? <LoaderCircle size={20} className="signin-spinner" aria-hidden="true" /> : provider.id === 'entra' ? <MicrosoftMark /> : <KeyRound size={21} aria-hidden="true" />}
                </span>
                <span className="signin-provider-text"><strong>{pending === provider.id ? 'Je wordt doorgestuurd…' : provider.id === 'entra' ? 'Doorgaan met Microsoft' : 'Doorgaan met Authentik'}</strong>
                  <span>{provider.configured ? provider.label : 'Momenteel niet beschikbaar'}</span></span>
                <ArrowRight size={18} className="signin-provider-arrow" aria-hidden="true" />
              </button>)}
              {error && <div className="signin-message" role="alert"><p>{error}</p><button type="button" className="signin-retry" onClick={retry}><RefreshCw size={14} aria-hidden="true" />Opnieuw proberen</button></div>}
              {noProviders && <div className="signin-message" role="status"><p>Aanmelden is momenteel niet beschikbaar. Neem contact op met je beheerder.</p><button type="button" className="signin-retry" onClick={retry}><RefreshCw size={14} aria-hidden="true" />Opnieuw controleren</button></div>}
            </>}
          </div>
          <div className="signin-security-note"><ShieldCheck size={17} aria-hidden="true" /><p>Veilig aanmelden via je organisatie.<span>Je account bepaalt wat je kunt bekijken en beheren.</span></p></div>
          <p className="signin-help">Problemen met aanmelden? Neem contact op met je beheerder.</p>
        </div>
        <footer className="signin-access-footer"><span>Unraid AppOps Gateway</span><span>ITWorx</span></footer>
      </main>
    </div>
  </div>;
};
