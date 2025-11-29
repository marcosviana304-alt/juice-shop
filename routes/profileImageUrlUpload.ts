/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import { Readable } from 'node:stream'
import { finished } from 'node:stream/promises'
import { type Request, type Response, type NextFunction } from 'express'

import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'
import logger from '../lib/logger'


// Allowed image host domains for inbound fetch
const ALLOWED_IMAGE_HOSTS = [
  'imgur.com',           // example host
  'i.imgur.com',         // example subdomain
  'cdn.example.com'      // add any other safe hosts here
]

// SSRF protection helper
function isSafeImageHost(userUrl: string): boolean {
  try {
    const u = new URL(userUrl)
    // Only allow http/https
    if (!['http:', 'https:'].includes(u.protocol)) return false
    // Hostname strict match (can expand to allow subdomains if needed)
    if (!ALLOWED_IMAGE_HOSTS.includes(u.hostname)) return false
    // Prevent localhost/private address (can optionally enhance for IPs)
    if (
      ['localhost', '127.0.0.1'].includes(u.hostname) ||
      u.hostname.startsWith('0.') ||
      u.hostname.startsWith('10.') ||
      u.hostname.startsWith('192.168.') ||
      u.hostname.startsWith('172.')
    ) return false
    return true
  } catch {
    return false
  }
}

export function profileImageUrlUpload () {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (req.body.imageUrl !== undefined) {
      const url = req.body.imageUrl
      if (url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
      const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
      if (loggedInUser) {
        try {
          if (!isSafeImageHost(url)) {
            // Invalid host: SSRF protection triggers
            logger.warn(`Blocked SSRF attempt or disallowed host: ${url}`)
            res.status(400).send('Invalid image host.')
            return
          }
          const response = await fetch(url)
          if (!response.ok || !response.body) {
            throw new Error('url returned a non-OK status code or an empty body')
          }
          const ext = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? url.split('.').slice(-1)[0].toLowerCase() : 'jpg'
          const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
          await finished(Readable.fromWeb(response.body as any).pipe(fileStream))
          await UserModel.findByPk(loggedInUser.data.id).then(async (user: UserModel | null) => { return await user?.update({ profileImage: `/assets/public/images/uploads/${loggedInUser.data.id}.${ext}` }) }).catch((error: Error) => { next(error) })
        } catch (error) {
          try {
            const user = await UserModel.findByPk(loggedInUser.data.id)
            await user?.update({ profileImage: url })
            logger.warn(`Error retrieving user profile image: ${utils.getErrorMessage(error)}; using image link directly`)
          } catch (error) {
            next(error)
            return
          }
        }
      } else {
        next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
        return
      }
    }
    res.location(process.env.BASE_PATH + '/profile')
    res.redirect(process.env.BASE_PATH + '/profile')
  }
}
