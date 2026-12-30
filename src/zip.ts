// Appends stored (uncompressed) entries to a zip archive without decompressing it: the existing local entries are
// kept as bytes, and a new central directory lists the old entries and the new ones. ZIP64 end records are written
// when the archive has more than 65,535 entries (OSV's npm all.zip has far more) or offsets beyond 4 GiB.
import { inflateRawSync } from 'node:zlib'

const CRC_TABLE = (() => {
  const t = new Uint32Array(256)
  for (let n = 0; n < 256; n++) {
    let c = n
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1
    t[n] = c >>> 0
  }
  return t
})()

export function crc32 (data: Uint8Array): number {
  let c = 0xffffffff
  for (let i = 0; i < data.length; i++) c = (CRC_TABLE[(c ^ (data[i] as number)) & 0xff] as number) ^ (c >>> 8)
  return (c ^ 0xffffffff) >>> 0
}

interface End { entries: number, cdSize: number, cdOffset: number }

function findEnd (zip: Buffer): End {
  // The end of central directory record: the last signature within the maximum comment length from the end.
  let eocd = -1
  for (let i = zip.length - 22; i >= Math.max(0, zip.length - 22 - 0xffff); i--) {
    // A real end record's comment reaches exactly the end of the archive (a comment may contain the signature).
    if (zip.readUInt32LE(i) === 0x06054b50 && i + 22 + zip.readUInt16LE(i + 20) === zip.length) { eocd = i; break }
  }
  if (eocd < 0) throw new Error('not a zip archive (no end of central directory record)')
  let entries = zip.readUInt16LE(eocd + 10)
  let cdSize = zip.readUInt32LE(eocd + 12)
  let cdOffset = zip.readUInt32LE(eocd + 16)
  const locator = eocd - 20
  // 0xffff entries may also be the real count of an archive without ZIP64 records (Python writes such archives).
  if ((entries === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) && locator >= 0 && zip.readUInt32LE(locator) === 0x07064b50) {
    const z64 = Number(zip.readBigUInt64LE(locator + 8))
    if (z64 + 56 > zip.length) throw new Error('corrupt zip archive (ZIP64 end record outside the archive)')
    if (zip.readUInt32LE(z64) !== 0x06064b50) throw new Error('ZIP64 end of central directory record missing')
    entries = Number(zip.readBigUInt64LE(z64 + 32))
    cdSize = Number(zip.readBigUInt64LE(z64 + 40))
    cdOffset = Number(zip.readBigUInt64LE(z64 + 48))
  }
  if (cdOffset + cdSize > zip.length) throw new Error('central directory outside the archive')
  return { entries, cdSize, cdOffset }
}

/** An empty zip archive (only the end of central directory record). */
export const EMPTY_ZIP: Uint8Array = Buffer.from([0x50, 0x4b, 0x05, 0x06, ...new Array(18).fill(0)])

/**
 * The archive with the entries appended (names are UTF-8; data is stored uncompressed). Existing entries whose name
 * `exclude` matches are dropped from the central directory (their bytes stay, unreferenced).
 */
export function appendToZip (input: Uint8Array, add: Array<{ name: string, data: Uint8Array }>, exclude?: (name: string) => boolean): Uint8Array {
  const zip = Buffer.from(input.buffer, input.byteOffset, input.byteLength)
  const { entries: entriesBefore, cdSize, cdOffset } = findEnd(zip)
  const local: Buffer[] = [zip.subarray(0, cdOffset)]
  const central: Buffer[] = []
  let entries = entriesBefore
  if (exclude === undefined) central.push(zip.subarray(cdOffset, cdOffset + cdSize))
  else {
    entries = 0
    let p = cdOffset
    for (let k = 0; k < entriesBefore; k++) {
      if (zip.readUInt32LE(p) !== 0x02014b50) throw new Error('bad central directory')
      const len = 46 + zip.readUInt16LE(p + 28) + zip.readUInt16LE(p + 30) + zip.readUInt16LE(p + 32)
      const name = zip.subarray(p + 46, p + 46 + zip.readUInt16LE(p + 28)).toString('utf8')
      if (!exclude(name)) { central.push(zip.subarray(p, p + len)); entries++ }
      p += len
    }
  }
  let offset = cdOffset
  // 1980-01-01 00:00 (DOS time): reproducible archives.
  const time = 0
  const date = (0 << 9) | (1 << 5) | 1
  for (const { name, data } of add) {
    const nameBytes = Buffer.from(name, 'utf8')
    if (data.length >= 0xffffffff || offset >= 0xffffffff) throw new Error('entries or offsets beyond 4 GiB are not supported')
    const crc = crc32(data)
    const lh = Buffer.alloc(30)
    lh.writeUInt32LE(0x04034b50, 0)
    lh.writeUInt16LE(20, 4) // version needed
    lh.writeUInt16LE(0x0800, 6) // UTF-8 names
    lh.writeUInt16LE(0, 8) // stored
    lh.writeUInt16LE(time, 10)
    lh.writeUInt16LE(date, 12)
    lh.writeUInt32LE(crc, 14)
    lh.writeUInt32LE(data.length, 18)
    lh.writeUInt32LE(data.length, 22)
    lh.writeUInt16LE(nameBytes.length, 26)
    lh.writeUInt16LE(0, 28)
    local.push(lh, nameBytes, Buffer.from(data.buffer, data.byteOffset, data.byteLength))
    const ch = Buffer.alloc(46)
    ch.writeUInt32LE(0x02014b50, 0)
    ch.writeUInt16LE(20, 4) // version made by
    ch.writeUInt16LE(20, 6)
    ch.writeUInt16LE(0x0800, 8)
    ch.writeUInt16LE(0, 10)
    ch.writeUInt16LE(time, 12)
    ch.writeUInt16LE(date, 14)
    ch.writeUInt32LE(crc, 16)
    ch.writeUInt32LE(data.length, 20)
    ch.writeUInt32LE(data.length, 24)
    ch.writeUInt16LE(nameBytes.length, 28)
    // extra, comment, disk, internal and external attributes: 0
    ch.writeUInt32LE(offset, 42)
    central.push(ch, nameBytes)
    offset += 30 + nameBytes.length + data.length
  }
  const total = entries + add.length
  const newCdOffset = offset
  const newCdSize = central.reduce((n, b) => n + b.length, 0)
  const tail: Buffer[] = []
  const zip64 = total >= 0xffff || newCdOffset >= 0xffffffff || newCdSize >= 0xffffffff
  if (zip64) {
    const rec = Buffer.alloc(56)
    rec.writeUInt32LE(0x06064b50, 0)
    rec.writeBigUInt64LE(44n, 4) // size of the rest of the record
    rec.writeUInt16LE(45, 12) // version made by
    rec.writeUInt16LE(45, 14) // version needed
    rec.writeBigUInt64LE(BigInt(total), 24)
    rec.writeBigUInt64LE(BigInt(total), 32)
    rec.writeBigUInt64LE(BigInt(newCdSize), 40)
    rec.writeBigUInt64LE(BigInt(newCdOffset), 48)
    const loc = Buffer.alloc(20)
    loc.writeUInt32LE(0x07064b50, 0)
    loc.writeBigUInt64LE(BigInt(newCdOffset + newCdSize), 8)
    loc.writeUInt32LE(1, 16) // total disks
    tail.push(rec, loc)
  }
  const eocd = Buffer.alloc(22)
  eocd.writeUInt32LE(0x06054b50, 0)
  eocd.writeUInt16LE(zip64 ? 0xffff : total, 8)
  eocd.writeUInt16LE(zip64 ? 0xffff : total, 10)
  eocd.writeUInt32LE(zip64 ? 0xffffffff : newCdSize, 12)
  eocd.writeUInt32LE(zip64 ? 0xffffffff : newCdOffset, 16)
  tail.push(eocd)
  return Buffer.concat([...local, ...central, ...tail])
}

/** The entries of a zip archive (stored or deflated), as name and content. */
export function* readZip (input: Uint8Array): Generator<{ name: string, data: Uint8Array }> {
  const zip = Buffer.from(input.buffer, input.byteOffset, input.byteLength)
  const { entries, cdOffset } = findEnd(zip)
  let p = cdOffset
  for (let i = 0; i < entries; i++) {
    if (zip.readUInt32LE(p) !== 0x02014b50) throw new Error('bad central directory entry')
    const method = zip.readUInt16LE(p + 10)
    let compressed = zip.readUInt32LE(p + 20)
    let uncompressed = zip.readUInt32LE(p + 24)
    const nameLength = zip.readUInt16LE(p + 28)
    const extraLength = zip.readUInt16LE(p + 30)
    const commentLength = zip.readUInt16LE(p + 32)
    let offset = zip.readUInt32LE(p + 42)
    const name = zip.toString('utf8', p + 46, p + 46 + nameLength)
    // ZIP64 extended information: the 64-bit values of the fields that are 0xffffffff, in this order.
    for (let e = p + 46 + nameLength; e + 4 <= p + 46 + nameLength + extraLength;) {
      const id = zip.readUInt16LE(e)
      const size = zip.readUInt16LE(e + 2)
      if (id === 0x0001) {
        let q = e + 4
        if (uncompressed === 0xffffffff) { uncompressed = Number(zip.readBigUInt64LE(q)); q += 8 }
        if (compressed === 0xffffffff) { compressed = Number(zip.readBigUInt64LE(q)); q += 8 }
        if (offset === 0xffffffff) { offset = Number(zip.readBigUInt64LE(q)) }
      }
      e += 4 + size
    }
    if (zip.readUInt32LE(offset) !== 0x04034b50) throw new Error(`bad local header for ${name}`)
    const start = offset + 30 + zip.readUInt16LE(offset + 26) + zip.readUInt16LE(offset + 28)
    if (start + compressed > zip.length) throw new Error(`corrupt zip archive (${name} runs past the end)`)
    const raw = zip.subarray(start, start + compressed)
    if (method === 0) yield { name, data: raw }
    else if (method === 8) yield { name, data: inflateRawSync(raw) }
    else throw new Error(`unsupported compression method ${method} for ${name}`)
    p += 46 + nameLength + extraLength + commentLength
  }
}
