import { describe, expect, it } from 'vitest'
import { changedFields } from './changedFields'

describe('changedFields', () => {
  const loaded = { display_name: 'Alice', email: 'a@example.com', phone: '13800138000 ' }

  it('sends nothing when nothing was edited, even if a stored value is padded', () => {
    expect(changedFields({ ...loaded }, loaded)).toEqual({})
  })

  it('sends only the edited field', () => {
    expect(changedFields({ ...loaded, display_name: ' Alicia ' }, loaded)).toEqual({ display_name: 'Alicia' })
  })

  it('does not take surrounding spaces for an edit', () => {
    expect(changedFields({ ...loaded, email: 'a@example.com ' }, loaded)).toEqual({})
  })

  it('sends an emptied field, so that it can be cleared', () => {
    expect(changedFields({ ...loaded, phone: '' }, loaded)).toEqual({ phone: '' })
  })

  it('reads a missing value as empty', () => {
    expect(changedFields({ email: '', phone: '1' }, { email: null })).toEqual({ phone: '1' })
    expect(changedFields({ email: 'x' }, null)).toEqual({ email: 'x' })
  })
})
