import { createLiveClient } from './liveClient';

const liveClient = createLiveClient();

export const appopsClient = {
  ...liveClient,
  get mode() {
    return 'live' as const;
  },
};

export type AppopsClient = typeof appopsClient;
