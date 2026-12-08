import { useQuery } from '@tanstack/react-query';
import { Activity, HardDrive, Network, ShieldCheck, Workflow } from 'lucide-react';

import { appopsClient } from '@/api/appopsClient';
import { RouteLoadingCard } from '@/components/RouteLoadingCard';
import { StatusChip } from '@/components/StatusChip';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';

const bytes = (value: number | null | undefined) => {
  if (value === null || value === undefined) return '—';
  return `${(value / 1024 ** 3).toFixed(1)} GiB`;
};

const minutes = (value: number | null | undefined) =>
  value === null || value === undefined ? '—' : `${Math.ceil(value / 60)} min`;

const RunnerFleet = () => {
  const fleetQuery = useQuery({
    queryKey: ['runner-fleet'],
    queryFn: () => appopsClient.getRunnerFleet(),
    refetchInterval: () => document.visibilityState === 'visible' ? 30_000 : false,
  });
  const fleet = fleetQuery.data;

  if (fleetQuery.isPending) {
    return <RouteLoadingCard state={{ title: 'CI Runner Fleet laden', message: 'Gitea-capaciteit en de afgescheiden DinD-sandbox worden read-only gecontroleerd.', facts: ['Geen Docker socket in AppOps', 'Geen secrets', 'Begrensde status'] }} />;
  }
  if (!fleet) {
    return <RouteLoadingCard state={{ title: 'CI Runner Fleet niet beschikbaar', message: 'De runnerstatus kon niet worden opgehaald.', facts: ['Controleer Gitea-connector', 'Controleer controller'] }} />;
  }

  const controller = fleet.controller;
  const candidates = controller.networks?.cleanupCandidates ?? [];
  const history = controller.history ?? [];

  return (
    <div className="space-y-8">
      <div>
        <p className="text-xs font-semibold uppercase tracking-[0.18em] text-blue-400">CI reliability</p>
        <div className="mt-2 flex items-center gap-3">
          <h2 className="text-3xl font-bold tracking-tight text-white">Runner Fleet</h2>
          <StatusChip status={fleet.status as never} />
        </div>
        <p className="mt-2 max-w-3xl text-sm text-slate-400">Capability-gebaseerde CI met een geïsoleerde Docker-in-Docker sandbox. Production deployment gebruikt deze runners niet.</p>
      </div>

      <div className="grid gap-4 md:grid-cols-3">
        {fleet.capabilities.map((capability) => (
          <Card key={capability.name} className="border-slate-800 bg-slate-950/70">
            <CardHeader className="pb-2"><CardTitle className="flex items-center gap-2 text-base text-slate-100"><Workflow className="h-4 w-4 text-blue-400" />{capability.name}</CardTitle></CardHeader>
            <CardContent><p className="text-2xl font-semibold text-slate-100">{capability.online}/{capability.total}</p><p className="mt-1 text-xs text-slate-400">online · {capability.busy} bezig</p></CardContent>
          </Card>
        ))}
      </div>

      <div className="grid gap-4 xl:grid-cols-2">
        <Card className="border-slate-800 bg-slate-950/70">
          <CardHeader><CardTitle className="flex items-center gap-2 text-slate-100"><Activity className="h-5 w-5 text-emerald-400" />Runners en wachtrij</CardTitle><CardDescription>Queue-redenen zijn afgeleid van de vereiste labels en online Gitea-capaciteit.</CardDescription></CardHeader>
          <CardContent className="space-y-4">
            <div className="space-y-2">{fleet.runners.map((runner) => <div key={runner.id} className="flex items-center justify-between rounded border border-slate-800 bg-slate-900/60 p-3"><div><p className="text-sm font-medium text-slate-100">{runner.name}</p><p className="mt-1 text-xs text-slate-400">{runner.labels.join(', ') || 'geen labels'}</p></div><p className="text-xs text-slate-300">{runner.status} · {runner.busy ? 'bezig' : 'idle'}</p></div>)}</div>
            {(fleet.queue.items?.length ?? 0) === 0 ? <p className="text-sm text-slate-400">Geen queued jobs.</p> : <div className="space-y-2">{fleet.queue.items?.map((job) => <div key={job.id} className="rounded border border-slate-800 p-3"><p className="text-sm text-slate-100">{job.name} · {minutes(job.ageSeconds)}</p><p className="mt-1 text-xs text-slate-400">{job.reason.replace(/_/g, ' ')} · vereist {job.labels.join(', ') || 'geen expliciet label'} · matching: {job.matchingRunners.join(', ') || 'geen'}</p></div>)}</div>}
          </CardContent>
        </Card>

        <Card className="border-slate-800 bg-slate-950/70">
          <CardHeader><CardTitle className="flex items-center gap-2 text-slate-100"><Network className="h-5 w-5 text-violet-400" />DinD-veiligheid en onderhoud</CardTitle><CardDescription>Alle automatische verwijderingen vereisen een lege, herkenbare Gitea-taaknetwork binnen de afgescheiden CI-daemon.</CardDescription></CardHeader>
          <CardContent className="space-y-4">
            <div className="grid grid-cols-2 gap-3 text-sm"><div className="rounded border border-slate-800 bg-slate-900/60 p-3"><p className="text-xs text-slate-400">Netwerken</p><p className="mt-1 font-semibold text-slate-100">{controller.networks?.count ?? '—'} / {controller.networks?.capacity ?? '—'}</p></div><div className="rounded border border-slate-800 bg-slate-900/60 p-3"><p className="text-xs text-slate-400">Vrije CI-opslag</p><p className="mt-1 font-semibold text-slate-100">{bytes(controller.storage?.freeBytes)}</p></div></div>
            <div><p className="mb-2 text-sm font-medium text-slate-100">Cleanup preview · {candidates.length} kandidaten</p>{candidates.length === 0 ? <p className="text-xs text-slate-400">Geen veilige stale resources gevonden.</p> : candidates.map((candidate) => <p key={candidate.id} className="py-1 text-xs text-slate-400">{candidate.name} · {minutes(candidate.ageSeconds)} · {candidate.reason.replace(/_/g, ' ')}</p>)}</div>
            <div><p className="mb-2 text-sm font-medium text-slate-100">Recente self-healing</p>{history.length === 0 ? <p className="text-xs text-slate-400">Nog geen mutaties vastgelegd.</p> : history.slice().reverse().slice(0, 6).map((event, index) => <p key={`${event.at}-${index}`} className="py-1 text-xs text-slate-400">{event.at} · {event.action} · {event.target} · {event.result}</p>)}</div>
          </CardContent>
        </Card>
      </div>

      <Card className="border-emerald-500/20 bg-emerald-500/5"><CardContent className="flex gap-3 p-4 text-sm text-emerald-100"><ShieldCheck className="mt-0.5 h-5 w-5 shrink-0 text-emerald-400" /><p>De controller kent uitsluitend vaste runner-identiteiten. AppOps krijgt geen Docker-socket, shell-opdracht, registratie-token of production deployment-credential.</p></CardContent></Card>
    </div>
  );
};

export default RunnerFleet;
