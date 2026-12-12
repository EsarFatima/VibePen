import { readFileSync } from 'node:fs'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it, vi } from 'vitest'
import { loadHistoryForUser, mapReport, readUploadScanReport, ReportView, type HistoryEntry } from './TemplateHome'

describe('ZIP scan responses', () => {
  it('uses the server error detail for failed scans', async () => {
    await expect(readUploadScanReport({
      ok: false,
      json: async () => ({ detail: 'Invalid or unsupported ZIP archive.' }),
    })).rejects.toThrow('Invalid or unsupported ZIP archive.')
  })

  it('surfaces the upload-size response from the API', async () => {
    await expect(readUploadScanReport({
      ok: false,
      json: async () => ({ detail: 'ZIP file exceeds the 128 MiB compressed upload limit.' }),
    })).rejects.toThrow('ZIP file exceeds the 128 MiB compressed upload limit.')
  })

  it('rejects successful responses that are not valid reports', async () => {
    await expect(readUploadScanReport({
      ok: true,
      json: async () => ({ target: 'project.zip', risk_score: 0 }),
    })).rejects.toThrow('invalid report')
  })

  it('rejects a success-status error payload instead of treating it as an empty scan', async () => {
    await expect(readUploadScanReport({
      ok: true,
      json: async () => ({
        target: 'project.zip',
        risk_score: 0,
        findings: [],
        detail: 'Semgrep could not start.',
      }),
    })).rejects.toThrow('Semgrep could not start.')
  })

  describe('failed ZIP upload state', () => {
    it('clears the previous report and renders a distinct upload error', () => {
      const source = readFileSync(new URL('./TemplateHome.tsx', import.meta.url), 'utf8')

      expect(source).toContain('setReport(null)')
      expect(source).toContain("setUploadError('')")
      expect(source).toContain('setUploadError(message)')
      expect(source).toContain('setStatus(message)')
      expect(source).toContain('!response.ok || body.error || body.detail')
      expect(source).toContain('className="template-upload-error" role="alert"')
    })
  })

  it('accepts a successful report with an empty findings list', async () => {
    await expect(readUploadScanReport({
      ok: true,
      json: async () => ({ target: 'project.zip', risk_score: 0, findings: [] }),
    })).resolves.toMatchObject({ target: 'project.zip', findings: [] })
  })
})

describe('production scan report mapping', () => {
  it('uses only backend-provided checks and preserves check errors', () => {
    const mapped = mapReport({
      target: 'https://example.test',
      risk_score: 10,
      findings: [
        { type: 'xss', severity: 'medium', title: 'Reflected XSS' },
        { type: 'idor', severity: 'critical', title: 'Broken access control' },
      ],
      check_results: [
        { id: 'headers', label: 'Security headers', scanner: 'Generic', status: 'passed', detail: 'Completed.' },
        { id: 'auth', label: 'Authenticated checks', scanner: 'DVWA', status: 'error', detail: 'Could not complete.' },
        { id: 'xss', label: 'Stored XSS', scanner: 'DVWA', status: 'skipped', detail: 'Opt-in required.' },
      ],
    })

    expect(mapped.findings.map(finding => finding.severity)).toEqual(['medium', 'critical'])
    expect(mapped.checks.map(check => check.status)).toEqual(['passed', 'error', 'skipped'])
    expect(mapped.checks.map(check => check.label)).toEqual([
      'Security headers',
      'Authenticated checks',
      'Stored XSS',
    ])
  })

  it('does not invent passed checks when a report omits coverage data', () => {
    const mapped = mapReport({
      target: 'https://example.test',
      risk_score: 0,
      findings: [],
    })

    expect(mapped.checks).toEqual([])
  })

  it('does not present URL fallback checks as ZIP static-analysis results', () => {
    const mapped = mapReport({
      target: 'Incozi.zip',
      scan_type: 'ZIP',
      risk_score: 7,
      findings: [
        { type: 'detect-hardcoded-generic-api-key', severity: 'high', title: 'API key exposed' },
      ],
      analysis_summary: { files_scanned: 5, files_not_scanned: 2, git_history_scanned: false },
    })

    expect(mapped.findings).toHaveLength(1)
    expect(mapped.findings[0]?.label).toBe('API key exposed')
    expect(mapped.checks).toEqual([])
  })

  it('renders findings, failed and skipped checks, and browser inspection status', () => {
    const markup = renderToStaticMarkup(createElement(ReportView, {
      report: {
        target: 'https://example.test',
        risk_score: 2,
        scan_status: 'partial',
        findings: [{
          type: 'insecure_session_cookie',
          severity: 'medium',
          title: 'Session cookie needs review',
          evidence: 'Secure attribute was not set.',
        }],
        check_results: [
          { id: 'headers', label: 'HTTP posture', status: 'finding', detail: 'A finding was returned.' },
          { id: 'browser', label: 'Browser secret scan', status: 'error', detail: 'Some pages were not inspected.' },
          { id: 'auth', label: 'Authenticated checks', status: 'skipped', detail: 'Test credentials were not configured.' },
        ],
        scanner_errors: [{
          scanner: 'Browser secret scan',
          check: 'Crawled JavaScript',
          message: 'Some crawled pages or scripts could not be fully inspected.',
        }],
        browser_observations: {
          pages: [
            { url: 'https://example.test/', status: 'inspected' },
            { url: 'https://example.test/account', status: 'error', detail: 'This page could not be fully inspected.' },
          ],
          links_inspected: 1,
          forms_inspected: 2,
          scripts_discovered: 3,
          scripts_inspected: 2,
          api_observations: [{ method: 'GET', url: 'https://example.test/api/profile', status: 200 }],
          blocked_requests: 1,
          out_of_scope_requests_blocked: 1,
          resource_limit_reached: false,
          link_limit_reached: false,
          page_limit_reached: false,
          secret_scan_incomplete: true,
        },
      },
    }))

    expect(markup).toContain('Session cookie needs review')
    expect(markup).toContain('class="error"')
    expect(markup).toContain('class="skipped"')
    expect(markup).toContain('Some crawled pages or scripts could not be fully inspected.')
    expect(markup).toContain('1 of 2 pages inspected')
    expect(markup).toContain('GET · HTTP 200')
    expect(markup).toContain('out-of-scope requests were blocked')
  })
})

describe('scan retention settings', () => {
  it('does not advertise client-only automatic report deletion', () => {
    const source = readFileSync(new URL('./TemplateHome.tsx', import.meta.url), 'utf8')

    expect(source).not.toContain('Auto-delete scan results after')
    expect(source).not.toContain('setRetention')
  })
})

describe('scan history loading', () => {
  const guestEntries: HistoryEntry[] = [{
    id: 'guest-scan',
    scanned_at: '2026-01-01T00:00:00Z',
    target: 'http://localhost:3000',
    risk_score: 0,
    total_findings: 0,
  }]
  const accountEntries: HistoryEntry[] = [{
    id: 'account-scan',
    scanned_at: '2026-01-02T00:00:00Z',
    target: 'https://example.test',
    risk_score: 3,
    total_findings: 1,
  }]

  it('loads guest history only from browser storage', async () => {
    const fetchHistory = vi.fn()
    const result = await loadHistoryForUser(
      null,
      fetchHistory,
      () => guestEntries,
    )

    expect(result).toEqual({ kind: 'loaded', history: guestEntries })
    expect(fetchHistory).not.toHaveBeenCalled()
  })

  it('loads authenticated history from the all-history endpoint', async () => {
    const fetchHistory = vi.fn(async () => ({
      ok: true,
      status: 200,
      json: async () => ({ history: accountEntries }),
    }))
    const result = await loadHistoryForUser(
      { email: 'user@example.test' },
      fetchHistory,
    )

    expect(result).toEqual({ kind: 'loaded', history: accountEntries })
    expect(fetchHistory).toHaveBeenCalledTimes(1)
    expect(fetchHistory).toHaveBeenCalledWith('/api/history/all')
  })

  it('returns guest history on 401 without requesting another history endpoint', async () => {
    const fetchHistory = vi.fn(async () => ({
      ok: false,
      status: 401,
      json: async () => ({}),
    }))
    const result = await loadHistoryForUser(
      { email: 'expired@example.test' },
      fetchHistory,
      () => guestEntries,
    )

    expect(result).toEqual({ kind: 'unauthenticated', history: guestEntries })
    expect(fetchHistory).toHaveBeenCalledTimes(1)
    expect(fetchHistory).toHaveBeenCalledWith('/api/history/all')
  })

  it('reports server and network errors without throwing', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined)
    const failedResponse = vi.fn(async () => ({
      ok: false,
      status: 503,
      json: async () => ({}),
    }))
    const failedNetwork = vi.fn(async () => {
      throw new Error('private network detail')
    })

    await expect(loadHistoryForUser({ email: 'user@example.test' }, failedResponse))
      .resolves.toEqual({ kind: 'error' })
    await expect(loadHistoryForUser({ email: 'user@example.test' }, failedNetwork))
      .resolves.toEqual({ kind: 'error' })
    expect(warn).toHaveBeenCalledTimes(2)
    expect(warn).toHaveBeenCalledWith('Unable to load scan history.')
    warn.mockRestore()
  })
})
