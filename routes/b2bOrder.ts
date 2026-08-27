/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import vm from 'node:vm'
import { type Request, type Response, type NextFunction } from 'express'
// @ts-expect-error FIXME due to non-existing type definitions for notevil
import { eval as safeEval } from 'notevil'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

function normalizeString (str: string): string {
  try {
    let decoded = str
    // 1. Decode ES6 unicode code point escapes: \u{XXXX}
    decoded = decoded.replace(/\\u\{([0-9a-fA-F]+)\}/g, (_, hex) => {
      return String.fromCodePoint(parseInt(hex, 16))
    })
    // 2. Decode standard unicode escapes: \uXXXX
    decoded = decoded.replace(/\\u([0-9a-fA-F]{4})/g, (_, hex) => {
      return String.fromCharCode(parseInt(hex, 16))
    })
    // 3. Decode hex escapes: \xXX
    decoded = decoded.replace(/\\x([0-9a-fA-F]{2})/g, (_, hex) => {
      return String.fromCharCode(parseInt(hex, 16))
    })
    // 4. Decode octal escapes: \143 or \043 (1 to 3 octal digits)
    decoded = decoded.replace(/\\([0-7]{1,3})/g, (_, octal) => {
      return String.fromCharCode(parseInt(octal, 8))
    })
    return decoded
  } catch {
    return str
  }
}

function validateOrderLinesData (orderLinesData: string) {
  const normalized = normalizeString(orderLinesData)

  // 1. Block backticks to prevent template literal bypasses
  if (normalized.includes('`')) {
    throw new Error('Invalid input: template literals are not allowed')
  }

  // 2. Block bracket property/computed property access
  if (/[^:\s,=\(\[]\s*\[/.test(normalized)) {
    throw new Error('Invalid input: bracket property access is not allowed')
  }

  // 3. Block forbidden keywords
  const forbiddenKeywords = [
    'constructor',
    'prototype',
    '__proto__',
    'process',
    'require',
    'child_process',
    'exec',
    'spawn',
    'Function',
    'eval',
    'safeEval',
    'global',
    'globalThis',
    'import',
    'mainModule',
    'fs',
    'os',
    'path',
    'getPrototypeOf',
    'setPrototypeOf',
    'defineProperty',
    'defineProperties',
    'getOwnProperty',
    'Reflect',
    'fromCharCode',
    'fromCodePoint',
    'concat'
  ]

  // Check for keywords case-insensitively and regardless of word boundaries to be safe
  const lowercaseNormalized = normalized.toLowerCase()
  for (const keyword of forbiddenKeywords) {
    if (lowercaseNormalized.includes(keyword.toLowerCase())) {
      throw new Error(`Invalid input: forbidden keyword '${keyword}' detected`)
    }
  }
}

export function b2bOrder () {
  return ({ body }: Request, res: Response, next: NextFunction) => {
    if (utils.isChallengeEnabled(challenges.rceChallenge) || utils.isChallengeEnabled(challenges.rceOccupyChallenge)) {
      const orderLinesData = body.orderLinesData || ''
      try {
        validateOrderLinesData(orderLinesData)
        const sandbox = { safeEval, orderLinesData }
        vm.createContext(sandbox)
        vm.runInContext('safeEval(orderLinesData)', sandbox, { timeout: 2000 })
        res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
      } catch (err) {
        if (utils.getErrorMessage(err).match(/Script execution timed out.*/) != null) {
          challengeUtils.solveIf(challenges.rceOccupyChallenge, () => { return true })
          res.status(503)
          next(new Error('Sorry, we are temporarily not available! Please try again later.'))
        } else {
          challengeUtils.solveIf(challenges.rceChallenge, () => { return utils.getErrorMessage(err) === 'Infinite loop detected - reached max iterations' })
          next(err)
        }
      }
    } else {
      res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
    }
  }

  function uniqueOrderNumber () {
    return security.hash(`${(new Date()).toString()}_B2B`)
  }

  function dateTwoWeeksFromNow () {
    return new Date(new Date().getTime() + (14 * 24 * 60 * 60 * 1000)).toISOString()
  }
}
