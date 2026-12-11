// The consent page lists what the preview endpoint returns for the scopes in
// the query. The server reads repeated `scope=`; axios's default array form
// `scope[]=` reached it as no scope at all, so the page never listed any.

import http from 'node:http'
import type { AddressInfo } from 'node:net'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'

import { portalClient } from './client'
import { portalApi } from './portal'

let server: http.Server
let lastURL = ''

beforeAll(async () => {
  server = http.createServer((req, res) => {
    lastURL = req.url || ''
    res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' })
    res.end(JSON.stringify({ code: 0, message: 'ok', data: { app: {}, scopes: [] } }))
  })
  await new Promise<void>((resolve) => server.listen(0, resolve))
  portalClient.defaults.baseURL = `http://127.0.0.1:${(server.address() as AddressInfo).port}/api/v1/portal`
})

afterAll(async () => {
  await new Promise<void>((resolve) => server.close(() => resolve()))
})

describe('portalApi.consentPreview', () => {
  it('sends each scope as a repeated scope parameter', async () => {
    await portalApi.consentPreview('42', ['openid', 'groups', 'grafana:read'])
    const q = new URL(lastURL, 'http://x').searchParams
    expect(q.get('app_id')).toBe('42')
    expect(q.getAll('scope')).toEqual(['openid', 'groups', 'grafana:read'])
    expect(q.has('scope[]')).toBe(false)
  })
})
