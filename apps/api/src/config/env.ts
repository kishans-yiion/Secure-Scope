export const env = {
  host: process.env.HOST || '127.0.0.1',
  port: Number(process.env.PORT || 4000),
  webOrigins: process.env.WEB_ORIGIN
    ? process.env.WEB_ORIGIN.split(',').map((s) => s.trim()).filter(Boolean)
    : ['http://localhost:5173', 'http://localhost:5174'],
  dbPath: process.env.SECURESCOPE_DB_PATH || '',
};
