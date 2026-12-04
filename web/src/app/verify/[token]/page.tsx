import Link from 'next/link';

import { peekEmailVerification, verifyEmail } from '@/lib/requests';

import { confirmEmailAction } from './actions';

export const dynamic = 'force-dynamic';

export default async function VerifyPage({ params }: { params: Promise<{ token: string }> }) {
  const { token } = await params;
  const link = await peekEmailVerification(token);

  // Opening the link only shows the question. Nothing is confirmed and no
  // review is queued until the requester presses the button below, so a mailbox
  // scanner that follows the link cannot authorize anything.
  if (link.outcome === 'ready') {
    return (
      <main>
        <div className="wrap">
          <div className="card">
            <h2>Confirm your email address</h2>
            <p>
              Confirming tells TCecure this request really came from you, and is the last thing you
              are asked to do. There is nothing to change on your website or your DNS.
            </p>
            {link.businessName ? (
              <p className="notice">
                Request: <b>{link.businessName}</b>
                {link.domain ? (
                  <>
                    {' '}
                    — review of <b>{link.domain}</b>
                  </>
                ) : null}
              </p>
            ) : null}
            <form action={confirmEmailAction}>
              <input type="hidden" name="token" value={token} />
              <button className="button" type="submit">
                Confirm my email address
              </button>
            </form>
            <p className="notice">
              If you did not ask for this review, ignore this page and nothing will run.
            </p>
          </div>
        </div>
      </main>
    );
  }

  if (link.outcome === 'used') {
    // Already confirmed: the call below is idempotent and only reads back which
    // of the two outcomes this request landed on.
    const { held } = await verifyEmail(token);
    return (
      <main>
        <div className="wrap">
          <div className="card">
            <h2>Email confirmed</h2>
            {held ? (
              <p>
                Thank you. Your address is not on the domain you asked us to review, so a TCecure
                reviewer will confirm the authorization with the business before anything runs.
                There is nothing further for you to do — no DNS record, no file, and no change to
                your website.
              </p>
            ) : (
              <p>
                Thank you — that was the last thing we needed. Your review is queued and takes a
                couple of minutes; a TCecure analyst then reviews the findings before you are sent a
                private briefing link. Nothing is needed from you in the meantime.
              </p>
            )}
            <p className="notice">
              Your status page shows the progress. Can&apos;t find the link? Reply to the
              confirmation email and a TCecure reviewer will send it again.
            </p>
          </div>
        </div>
      </main>
    );
  }

  if (link.outcome === 'expired') {
    return (
      <main>
        <div className="wrap">
          <div className="card">
            <h2>That link has expired</h2>
            <p>
              Confirmation links are short-lived. Submit the form again and a new one will be sent to
              the same address.
            </p>
            <p>
              <Link className="button" href="/#request">
                Start again
              </Link>
            </p>
          </div>
        </div>
      </main>
    );
  }

  return (
    <main>
      <div className="wrap">
        <div className="card">
          <h2>That link is not valid</h2>
          <p>
            It may have been copied incompletely, or the request may have been removed. Submitting
            the form again will send a fresh link.
          </p>
          <p>
            <Link className="button" href="/#request">
              Start again
            </Link>
          </p>
        </div>
      </div>
    </main>
  );
}
