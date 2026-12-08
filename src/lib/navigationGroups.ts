import {
  Activity,
  AlertTriangle,
  BellRing,
  Box,
  CheckCircle2,
  ClipboardList,
  Container,
  Database,
  FileSearch,
  GitBranch,
  Globe,
  HardDrive,
  History,
  Key,
  Layers,
  LayoutDashboard,
  Map,
  Mic,
  MonitorCog,
  Network,
  PlayCircle,
  Radar,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Terminal,
  Unplug,
  type LucideIcon,
} from "lucide-react";

export type NavigationItem = {
  icon: LucideIcon;
  label: string;
  path: string;
  activeMatch?: "exact" | "prefix";
};

export type NavigationGroup = {
  label: string;
  items: NavigationItem[];
};

export const navigationGroups: NavigationGroup[] = [
  {
    label: "Core",
    items: [
      { icon: LayoutDashboard, label: "Overzicht", path: "/" },
      { icon: Terminal, label: "Command Center", path: "/command-center" },
      { icon: Activity, label: "Jobs & Runs", path: "/jobs" },
    ],
  },
  {
    label: "Infrastructure",
    items: [
      { icon: Box, label: "Apps", path: "/apps" },
      { icon: Container, label: "Containers", path: "/containers" },
      { icon: Layers, label: "Stacks", path: "/stacks" },
      { icon: GitBranch, label: "Deployments", path: "/deployments" },
      { icon: Activity, label: "Runner Fleet", path: "/runner-fleet" },
      { icon: Radar, label: "Inventory", path: "/inventory" },
      { icon: Map, label: "Operations Map", path: "/operations-map" },
    ],
  },
  {
    label: "Host & Storage",
    items: [
      { icon: HardDrive, label: "Unraid", path: "/unraid" },
      { icon: MonitorCog, label: "Virtual Machines", path: "/vms" },
      { icon: Database, label: "Storage & Volumes", path: "/storage" },
    ],
  },
  {
    label: "Exposure & Media",
    items: [
      { icon: Globe, label: "Exposure Center", path: "/network" },
      { icon: GitBranch, label: "Media Pipeline", path: "/media-pipeline" },
    ],
  },
  {
    label: "Safety & Governance",
    items: [
      { icon: ShieldAlert, label: "Safety Center", path: "/safety" },
      { icon: AlertTriangle, label: "Incidenten", path: "/incidents" },
      { icon: ShieldCheck, label: "Policies", path: "/policies" },
      { icon: CheckCircle2, label: "Approvals", path: "/approvals" },
      { icon: History, label: "Audit Log", path: "/audit" },
      { icon: PlayCircle, label: "Playbooks", path: "/playbooks" },
      { icon: BellRing, label: "Notificaties", path: "/notifications" },
    ],
  },
  {
    label: "AI & Automation",
    items: [
      { icon: Sparkles, label: "AI Manager", path: "/ai", activeMatch: "exact" },
      { icon: FileSearch, label: "AI Security Reviewer", path: "/ai/security-reviewer" },
      { icon: ClipboardList, label: "AI Remediation Planner", path: "/ai/remediation-planner" },
      { icon: Mic, label: "Voice Bridge", path: "/voice" },
      { icon: Network, label: "MCP, RAG & n8n", path: "/integrations" },
    ],
  },
  {
    label: "Configuration",
    items: [
      { icon: Unplug, label: "Connectors", path: "/connectors" },
      { icon: Key, label: "Secrets Vault", path: "/secrets" },
      { icon: Settings, label: "Instellingen", path: "/settings" },
    ],
  },
];

export const flattenNavigationGroups = (groups: NavigationGroup[] = navigationGroups): NavigationItem[] =>
  groups.flatMap((group) => group.items);

export const isNavigationItemActive = (currentPath: string, itemPath: string): boolean => {
  if (itemPath === "/") {
    return currentPath === "/";
  }

  return currentPath === itemPath || currentPath.startsWith(`${itemPath}/`);
};

export const isNavigationActive = (currentPath: string, item: NavigationItem): boolean => {
  if (item.path === "/" || item.activeMatch === "exact") {
    return currentPath === item.path;
  }

  return isNavigationItemActive(currentPath, item.path);
};

export const findActiveNavigationGroup = (
  currentPath: string,
  groups: NavigationGroup[] = navigationGroups,
): NavigationGroup | undefined =>
  groups.find((group) => group.items.some((item) => isNavigationActive(currentPath, item)));
