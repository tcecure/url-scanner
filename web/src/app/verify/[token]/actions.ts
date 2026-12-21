'use server';

import { redirect } from 'next/navigation';

import { verifyEmail } from '@/lib/requests';

/**
 * Confirm an email address, from the requester's own click.
 *
 * This is deliberately a POST: a mailbox scanner that fetches the link gets the
 * confirmation page, not an authorized review.
 */
export async function confirmEmailAction(form: FormData): Promise<void> {
  const token = String(form.get('token') ?? '');
  if (token) await verifyEmail(token);
  redirect(`/verify/${encodeURIComponent(token)}`);
}
