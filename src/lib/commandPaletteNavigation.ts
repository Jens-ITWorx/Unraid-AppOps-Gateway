import type { NavigationGroup, NavigationItem } from "./navigationGroups";

export type CommandPaletteItem = NavigationItem & {
  searchLabel: string;
};

export type CommandPaletteGroup = {
  label: string;
  items: CommandPaletteItem[];
};

export const buildCommandPaletteGroups = (groups: NavigationGroup[]): CommandPaletteGroup[] =>
  groups.map((group) => ({
    label: group.label,
    items: group.items.map((item) => ({
      ...item,
      searchLabel: item.label,
    })),
  }));
