import { client } from './client'
import type { ApiResponse } from '../types'

// ResourceServer — an RFC 8707 protected resource a client may request a
// token for. `identifier` becomes the token's `aud` and is immutable.
export interface ResourceServerScope {
  name: string
  description: string
}

export interface ResourceServer {
  id: string
  identifier: string
  name: string
  description: string
  enabled: boolean
  // Scopes the resource declares; a token bound to it carries the granted
  // ones in its `scope` claim.
  scopes: ResourceServerScope[]
  created_at: string
  updated_at: string
}

export const resourceServerApi = {
  list: () =>
    client.get<ApiResponse<ResourceServer[]>>('/oidc/resource-servers').then(r => r.data.data),
  create: (data: { identifier: string; name: string; description?: string; scopes?: ResourceServerScope[] }) =>
    client.post<ApiResponse<ResourceServer>>('/oidc/resource-servers', data).then(r => r.data.data),
  update: (id: string, data: { name?: string; description?: string; enabled?: boolean; scopes?: ResourceServerScope[] }) =>
    client.put<ApiResponse<ResourceServer>>(`/oidc/resource-servers/${id}`, data).then(r => r.data.data),
  delete: (id: string) =>
    client.delete<ApiResponse<null>>(`/oidc/resource-servers/${id}`).then(r => r.data),
}
