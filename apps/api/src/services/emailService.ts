export interface EmailNotificationPayload {
  to: string;
  subject: string;
  body: string;
}

export async function sendEmailNotification(payload: EmailNotificationPayload): Promise<{ queued: boolean }> {
  if (process.env.NODE_ENV !== 'test') {
    console.log(`[EMAIL] Queued notification to ${payload.to}: ${payload.subject}`);
  }
  return { queued: true };
}
