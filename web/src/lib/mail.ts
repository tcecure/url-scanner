import { query } from '@/lib/db';
import { config } from '@/lib/config';

export type Mail = {
  to: string;
  subject: string;
  body: string;
  html?: string;
  requestId?: string | null;
  kind: 'verify_email' | 'snapshot_ready' | 'reviewer_alert';
};

/**
 * Every message is written to `email_outbox` first and sent from there by the
 * worker. Until a TCecure sending identity exists the outbox is the delivery
 * record, and nothing is sent — no other domain's relay is used in its place.
 */
export async function enqueueMail(mail: Mail): Promise<void> {
  await query(
    `INSERT INTO email_outbox (request_id, template, to_address, subject, body_text, body_html, transport, status)
          VALUES ($1, $2, $3, $4, $5, $6, $7, 'pending')`,
    [
      mail.requestId ?? null,
      mail.kind,
      mail.to,
      mail.subject,
      mail.body,
      mail.html ?? null,
      process.env.MAIL_TRANSPORT ?? 'log',
    ],
  );
}

const SIGNOFF = `
TCecure
Cyber risk, compliance and assessment services
https://tcecure.com
`;

export function verifyEmailBody(contactName: string, business: string, link: string): string {
  return `Hello ${contactName},

You asked TCecure for a free External Exposure Snapshot for ${business}.

Confirm this address to continue:
${link}

That is the only step we need from you — there is nothing to change on your
website or your DNS. The link stops working in ${config.verifyTokenTtlHours()} hours. If you did not ask
for this review, ignore this message and nothing further happens: no review
runs until the address is confirmed.
${SIGNOFF}`;
}

export function staffAuthorizationBody(
  business: string,
  domain: string,
  contactEmail: string,
  staffUrl: string,
): string {
  return `A snapshot request is held for an authorization decision.

Business: ${business}
Domain:   ${domain}
Contact:  ${contactEmail}

The confirmed email address is not on the domain being reviewed, so the
authorization is unclear and nothing has been observed. Confirm the
authorization with the business, then record the basis in the review queue:
${staffUrl}
${SIGNOFF}`;
}

export function snapshotReadyBody(contactName: string, business: string, link: string, hours: number): string {
  return `Hello ${contactName},

Your External Exposure Snapshot for ${business} has been reviewed by a TCecure
analyst and is ready.

Read it here (private link, expires in ${hours} hours):
${link}

The briefing records what is publicly observable about your website and email
domain at the time it was reviewed. It is a limited public review, not a
penetration test or a comprehensive vulnerability assessment. Reply to this
message if you would like to discuss a full assessment.
${SIGNOFF}`;
}

const NAVY = '#282973';
const ORANGE = '#f78a1e';
const INK = '#16181d';
const MUTED = '#5b6070';
const PAGE = '#f5f6fa';
const LINE = '#dfe2ea';
const FONT = "-apple-system, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif";

export function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

type BrandedMail = {
  preheader: string;
  heading: string;
  paragraphs: string[];
  action?: { label: string; url: string };
  afterAction?: string[];
};

/**
 * The HTML alternative sent alongside every text body. Table layout and inline
 * styles, because mail clients ignore stylesheets; the logo is the one the site
 * serves, and its alt text keeps the header readable when images are blocked.
 * Every argument is plain text and is escaped here.
 */
export function brandedHtml(mail: BrandedMail): string {
  const base = config.publicBaseUrl();
  const p = (text: string) =>
    `<p style="margin:0 0 16px;font-size:16px;line-height:1.55;color:${INK};">${escapeHtml(text)}</p>`;
  const action = mail.action
    ? `<table role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin:8px 0 24px;">
<tr><td style="border-radius:6px;background:${ORANGE};">
<a href="${escapeHtml(mail.action.url)}" style="display:inline-block;padding:14px 28px;font-family:${FONT};font-size:16px;font-weight:700;color:#1a1a1a;text-decoration:none;border-radius:6px;">${escapeHtml(mail.action.label)}</a>
</td></tr></table>
<p style="margin:0 0 24px;font-size:13px;line-height:1.5;color:${MUTED};">If the button does not work, copy this address into your browser:<br><a href="${escapeHtml(mail.action.url)}" style="color:${NAVY};word-break:break-all;">${escapeHtml(mail.action.url)}</a></p>`
    : '';
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light">
<title>${escapeHtml(mail.heading)}</title>
</head>
<body style="margin:0;padding:0;background:${PAGE};font-family:${FONT};">
<div style="display:none;max-height:0;overflow:hidden;opacity:0;">${escapeHtml(mail.preheader)}</div>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background:${PAGE};">
<tr><td align="center" style="padding:24px 12px;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="max-width:600px;background:#ffffff;border:1px solid ${LINE};border-radius:8px;overflow:hidden;">
<tr><td style="background:${NAVY};padding:20px 28px;border-bottom:4px solid ${ORANGE};">
<a href="https://tcecure.com" style="text-decoration:none;"><img src="${base}/brand/tcecure-logo-white.png" width="160" alt="TCecure" style="display:block;width:160px;max-width:160px;height:auto;border:0;color:#ffffff;font-family:${FONT};font-size:24px;font-weight:700;"></a>
</td></tr>
<tr><td style="padding:32px 28px 8px;font-family:${FONT};">
<h1 style="margin:0 0 20px;font-size:22px;line-height:1.3;color:${NAVY};">${escapeHtml(mail.heading)}</h1>
${mail.paragraphs.map(p).join('\n')}
${action}
${(mail.afterAction ?? []).map(p).join('\n')}
</td></tr>
<tr><td style="padding:20px 28px 28px;border-top:1px solid ${LINE};font-family:${FONT};">
<p style="margin:0 0 6px;font-size:14px;font-weight:700;color:${NAVY};">TCecure</p>
<p style="margin:0 0 12px;font-size:13px;line-height:1.5;color:${MUTED};">Cyber risk, compliance and assessment services</p>
<p style="margin:0;font-size:12px;line-height:1.5;color:${MUTED};">The External Exposure Snapshot is a limited review of information your organization already publishes to the internet. It is not a penetration test or a comprehensive vulnerability assessment.<br><a href="https://tcecure.com" style="color:${NAVY};">tcecure.com</a> &middot; <a href="${base}/privacy" style="color:${NAVY};">Privacy notice</a></p>
</td></tr>
</table>
</td></tr>
</table>
</body>
</html>`;
}

export function verifyEmailHtml(contactName: string, business: string, link: string): string {
  return brandedHtml({
    preheader: `Confirm your address to start the External Exposure Snapshot for ${business}.`,
    heading: 'Confirm your snapshot request',
    paragraphs: [
      `Hello ${contactName},`,
      `You asked TCecure for a free External Exposure Snapshot for ${business}. Confirm this address to continue.`,
    ],
    action: { label: 'Confirm my email address', url: link },
    afterAction: [
      'That is the only step we need from you: there is nothing to change on your website or your DNS.',
      `The link stops working in ${config.verifyTokenTtlHours()} hours. If you did not ask for this review, ignore this message and nothing further happens: no review runs until the address is confirmed.`,
    ],
  });
}

export function staffAuthorizationHtml(
  business: string,
  domain: string,
  contactEmail: string,
  staffUrl: string,
): string {
  return brandedHtml({
    preheader: `Authorization to confirm for ${business} (${domain}).`,
    heading: 'A request is held for an authorization decision',
    paragraphs: [
      `Business: ${business}`,
      `Domain: ${domain}`,
      `Contact: ${contactEmail}`,
      'The confirmed email address is not on the domain being reviewed, so the authorization is unclear and nothing has been observed. Confirm the authorization with the business, then record the basis in the review queue.',
    ],
    action: { label: 'Open the review queue', url: staffUrl },
  });
}

export function snapshotReadyHtml(contactName: string, business: string, link: string, hours: number): string {
  return brandedHtml({
    preheader: `Your External Exposure Snapshot for ${business} is ready. The private link expires in ${hours} hours.`,
    heading: 'Your External Exposure Snapshot is ready',
    paragraphs: [
      `Hello ${contactName},`,
      `Your External Exposure Snapshot for ${business} has been reviewed by a TCecure analyst and is ready.`,
    ],
    action: { label: 'Read your snapshot', url: link },
    afterAction: [
      `This is a private link and it expires in ${hours} hours.`,
      'The briefing records what is publicly observable about your website and email domain at the time it was reviewed. It is a limited public review, not a penetration test or a comprehensive vulnerability assessment. Reply to this message if you would like to discuss a full assessment.',
    ],
  });
}
