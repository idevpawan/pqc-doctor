export const sessions = {
  refreshToken: varchar('refresh_token', { length: 255 }),
  userAgent: varchar('user_agent', { length: 255 }),
  signature: varchar('signature', {
    length: 512,
  }),
};

declare function varchar(name: string, config: { length: number }): unknown;
