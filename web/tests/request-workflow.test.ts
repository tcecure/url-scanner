import { readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import {
  brandedHtml,
  snapshotReadyHtml,
  staffAuthorizationBody,
  verifyEmailBody,
  verifyEmailHtml,
} from '../src/lib/mail';
import { submissionSchema } from '../src/lib/requests';
import { emailMatchesTarget } from '../src/lib/target';

const src = (...parts: string[]) => join(__dirname, '..', 'src', ...parts);
const read = (...parts: string[]) => readFileSync(src(...parts), 'utf8');

const LANDING = ['app', 'page.tsx'];
const STATUS = ['app', 'status', '[token]', 'page.tsx'];
const PRIVACY = ['app', 'privacy', 'page.tsx'];
const FORM = ['components', 'RequestForm.tsx'];
const CUSTOMER_PAGES = [LANDING, STATUS, ['app', 'verify', '[token]', 'page.tsx'], PRIVACY, FORM];

describe('the submission form', () => {
  it('still refuses a submission without the authorization statement', () => {
    const submission = {
      businessName: 'Example Manufacturing LLC',
      website: 'example.test',
      contactName: 'Dana Reyes',
      contactEmail: 'dana@example.test',
      marketingConsent: false,
    };
    expect(submissionSchema.safeParse(submission).success).toBe(false);
    expect(submissionSchema.safeParse({ ...submission, authorization: false }).success).toBe(false);
    expect(submissionSchema.safeParse({ ...submission, authorization: true }).success).toBe(true);
  });

  it('asks for nothing beyond the business, the site and how to reach someone', () => {
    const fields = Object.keys(submissionSchema.shape);
    expect(fields).toEqual([
      'businessName',
      'website',
      'contactName',
      'contactEmail',
      'authorization',
      'marketingConsent',
      'company_website',
      'formLoadedAt',
    ]);
  });
});

describe('the customer-facing pages', () => {
  it('never ask for a DNS record, a file or any change to the website', () => {
    for (const page of CUSTOMER_PAGES) {
      const text = read(...page);
      expect(text, page.join('/')).not.toMatch(/site-verification/i);
      expect(text, page.join('/')).not.toMatch(/\.well-known/i);
      expect(text, page.join('/')).not.toMatch(/TXT record/i);
      expect(text, page.join('/')).not.toMatch(/I've published it|I&apos;ve published it/i);
    }
  });

  it('never describe the customer as having proven control of the domain', () => {
    for (const page of CUSTOMER_PAGES) {
      const text = read(...page);
      expect(text, page.join('/')).not.toMatch(/prove (you )?control|proven control|control verified/i);
    }
  });

  it('keep the authorization checkbox and the review gate in the copy', () => {
    const form = read(...FORM);
    expect(form).toContain('name="authorization"');
    expect(form).toContain('required');
    expect(read(...LANDING)).toMatch(/analyst reviews the findings before anything is sent/i);
    expect(read(...PRIVACY)).toMatch(/no findings are released until/i);
  });

  it('tell an unclear request it is held for TCecure, with nothing to do', () => {
    const status = read(...STATUS);
    expect(status).toMatch(/reviewer is confirming your authorization/i);
    expect(status).toMatch(/nothing for you to publish or change/i);
  });

  it('describe only the public observations the worker makes', () => {
    const landing = read(...LANDING);
    expect(landing).toMatch(/Public DNS records/);
    expect(landing).toMatch(/SPF and DMARC/);
    expect(landing).toMatch(/No port scanning/);
    expect(landing).toMatch(/No crawling past your home page/);
  });
});

describe('the privacy notice', () => {
  it('points at the main TCecure policy', () => {
    const privacy = read(...PRIVACY);
    expect(privacy).toContain('TCecure-Privacy-Policy.pdf');
    expect(privacy).toMatch(/TCecure Privacy Policy/);
  });

  it('covers each subject the Service handles', () => {
    const privacy = read(...PRIVACY);
    for (const heading of [
      'Personal Information',
      'Use of Personal Information',
      'Disclosure of Personal Information',
      'What the review observes',
      'Report delivery',
      'Other Information',
      'Service providers',
      'Security',
      'Retention, backups and deletion',
      'Choices and access',
      'Contact us',
    ]) {
      expect(privacy, heading).toContain(`>${heading}<`);
    }
  });

  it('states the retention and link lifetimes the app actually enforces', () => {
    const privacy = read(...PRIVACY);
    expect(privacy).toContain('config.retentionDays()');
    expect(privacy).toContain('config.reportLinkTtlHours()');
    expect(privacy).toMatch(/deleted after 14 days/);
    expect(privacy).toMatch(/privacy@tcecure\.com/);
  });

  it('claims no practice the Service does not follow', () => {
    const privacy = read(...PRIVACY);
    expect(privacy).not.toMatch(/we (use|collect) cookies|Flash|web beacons|focus group/i);
    expect(privacy).toMatch(/set no cookies and use no pixel tags, analytics/);
    expect(privacy).toMatch(/not a penetration test/);
  });
});

describe('the probing endpoint and button', () => {
  it('are gone, so no customer action can queue an authorization probe', () => {
    expect(existsSync(src('app', 'api', 'authorization', 'route.ts'))).toBe(false);
    expect(existsSync(src('components', 'AuthorizationCheck.tsx'))).toBe(false);
    expect(read('lib', 'requests.ts')).not.toContain('authorization_probe');
  });
});

describe('the mail copy', () => {
  it('asks only for the confirmation and claims no proof of control', () => {
    const body = verifyEmailBody('Dana Reyes', 'Example Manufacturing LLC', 'https://scan.tcecure.test/verify/x');
    expect(body).toMatch(/nothing to change on your\nwebsite or your DNS/);
    expect(body).not.toMatch(/control of the website/i);
    expect(body).not.toMatch(/TXT|well-known/i);
  });

  it('tells a reviewer what to confirm when the authorization is unclear', () => {
    const body = staffAuthorizationBody(
      'Example Manufacturing LLC',
      'example.test',
      'dana@contractor.test',
      'https://scan.tcecure.test/staff',
    );
    expect(body).toMatch(/held for an authorization decision/);
    expect(body).toMatch(/nothing has been observed/);
    expect(body).toContain('https://scan.tcecure.test/staff');
  });
});

describe('the branded mail', () => {
  it('carries the TCecure logo, the action link and the limited-review statement', () => {
    const html = verifyEmailHtml('Dana Reyes', 'Example Manufacturing LLC', 'https://scan.tcecure.test/verify/x');
    expect(html).toMatch(/<img src="[^"]+\/brand\/tcecure-logo-white\.png"[^>]*alt="TCecure"/);
    expect(html).toContain('href="https://scan.tcecure.test/verify/x"');
    expect(html).toMatch(/not a penetration test/);
    expect(html).not.toMatch(/TXT|well-known/i);
  });

  it('states the expiry on the delivery link', () => {
    const html = snapshotReadyHtml('Dana Reyes', 'Example Manufacturing LLC', 'https://scan.tcecure.test/r/x', 72);
    expect(html).toContain('href="https://scan.tcecure.test/r/x"');
    expect(html).toMatch(/expires in 72 hours/);
  });

  it('escapes what the requester typed', () => {
    const html = brandedHtml({
      preheader: 'x',
      heading: 'x',
      paragraphs: ['Hello <script>alert(1)</script> & "co"'],
      action: { label: 'Go', url: 'https://scan.tcecure.test/r/a"onmouseover="x' },
    });
    expect(html).not.toContain('<script>');
    expect(html).toContain('&lt;script&gt;');
    expect(html).not.toContain('a"onmouseover');
  });
});

describe('which requests are clear enough to run', () => {
  it('accepts the authorization of a work address on the domain under review', () => {
    expect(emailMatchesTarget('dana@example.test', 'example.test')).toBe(true);
    expect(emailMatchesTarget('dana@example.test', 'shop.example.test')).toBe(true);
  });

  it('holds anything else for a reviewer rather than assuming it', () => {
    expect(emailMatchesTarget('dana@contractor.test', 'example.test')).toBe(false);
    // A delegated subdomain mailbox does not speak for the parent domain.
    expect(emailMatchesTarget('dana@shop.example.test', 'example.test')).toBe(false);
    expect(emailMatchesTarget('dana@example.test.attacker.test', 'example.test')).toBe(false);
  });
});

describe('the confirmation link', () => {
  const page = read('app', 'verify', '[token]', 'page.tsx');
  const action = read('app', 'verify', '[token]', 'actions.ts');

  it('only reads the link when it is opened, so a mailbox scanner authorizes nothing', () => {
    expect(page).toMatch(/peekEmailVerification/);
    expect(page).toMatch(/<form action={confirmEmailAction}>/);
    const ready = page.slice(page.indexOf("outcome === 'ready'"), page.indexOf("outcome === 'used'"));
    expect(ready).not.toMatch(/verifyEmail\(/);
  });

  it('confirms only from the requester own submission', () => {
    expect(action).toMatch(/'use server'/);
    expect(action).toMatch(/verifyEmail\(token\)/);
  });
});
