export type CommandPaletteShortcutLike = {
  ctrlKey?: boolean;
  key: string;
  metaKey?: boolean;
};

export const isCommandPaletteShortcut = (event: CommandPaletteShortcutLike): boolean =>
  event.key.toLowerCase() === "k" && Boolean(event.metaKey || event.ctrlKey);

export const createCommandPaletteShortcutEvent = (): KeyboardEvent =>
  new KeyboardEvent("keydown", { bubbles: true, key: "k", metaKey: true });
