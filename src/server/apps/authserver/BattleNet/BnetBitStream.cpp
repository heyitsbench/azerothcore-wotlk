/*
 * This file is part of the AzerothCore Project. See AUTHORS file for Copyright information
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for
 * more details.
 *
 * You should have received a copy of the GNU General Public License along
 * with this program. If not, see <http://www.gnu.org/licenses/>.
 */

#include "BnetBitStream.h"
#include <cstring>

namespace BattleNet
{
    // Authentic 2010 Blizzard Password.dll SHA-256 module ID:
    // 8f52906a2c85b416a595702251570f96d3522f39237603115f2f1ab24962043c
    std::array<uint8, 32> const kPasswordModuleHash =
    {
        0x8F, 0x52, 0x90, 0x6A, 0x2C, 0x85, 0xB4, 0x16, 0xA5, 0x95, 0x70, 0x22, 0x51, 0x57, 0x0F, 0x96,
        0xD3, 0x52, 0x2F, 0x39, 0x23, 0x76, 0x03, 0x11, 0x5F, 0x2F, 0x1A, 0xB2, 0x49, 0x62, 0x04, 0x3C
    };

    std::array<uint8, 32> const kSelectGameAccountModuleHash =
    {
        0x53, 0x65, 0x6C, 0x65, 0x63, 0x74, 0x47, 0x61, 0x6D, 0x65, 0x41, 0x63, 0x63, 0x6F, 0x75, 0x6E,
        0x74, 0x2E, 0x61, 0x75, 0x74, 0x68, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02
    };

    std::array<uint8, 32> const kThumbprintModuleHash =
    {
        0x54, 0x68, 0x75, 0x6D, 0x62, 0x70, 0x72, 0x69, 0x6E, 0x74, 0x2E, 0x61, 0x75, 0x74, 0x68, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03
    };

    AccountFullName SplitFullName(std::string const& fullName, std::string const& fallbackEmail)
    {
        AccountFullName out;
        std::string const& src = fullName.empty() ? fallbackEmail : fullName;
        std::size_t spacePos = src.find(' ');
        if (spacePos != std::string::npos)
        {
            out.GivenName = src.substr(0, spacePos);
            out.Surname = src.substr(spacePos + 1);
        }
        else
        {
            std::size_t atPos = src.find('@');
            out.GivenName = (atPos != std::string::npos) ? src.substr(0, atPos) : src;
            out.Surname = "";
        }

        return out;
    }

    // =========================================================================
    // BitWriter
    // =========================================================================
    BitWriter::BitWriter(std::size_t reserveBytes) : _bitPos(0)
    {
        _buffer.reserve(reserveBytes);
    }

    void BitWriter::WriteBits(uint64 value, int bitCount)
    {
        if (bitCount <= 0)
            return;

        std::size_t remaining = static_cast<std::size_t>(bitCount);
        std::size_t needBytes = (_bitPos + remaining + 7) >> 3;
        if (_buffer.size() < needBytes)
            _buffer.resize(needBytes, 0);

        while (remaining > 0)
        {
            std::size_t bytePos = _bitPos >> 3;
            std::size_t bitOff = _bitPos & 7;
            std::size_t avail = 8 - bitOff;
            std::size_t take = (remaining < avail) ? remaining : avail;
            std::size_t shift = remaining - take;
            uint8 mask = static_cast<uint8>((1u << take) - 1u);
            uint8 chunk = static_cast<uint8>((value >> shift) & mask);
            _buffer[bytePos] = static_cast<uint8>((_buffer[bytePos] & ~static_cast<uint8>(mask << bitOff)) | (chunk << bitOff));
            _bitPos += take;
            remaining -= take;
        }
    }

    void BitWriter::WriteBool(bool value)
    {
        WriteBits(value ? 1ULL : 0ULL, 1);
    }

    void BitWriter::WriteU8(uint8 value)
    {
        WriteBits(value, 8);
    }

    void BitWriter::WriteU16(uint16 value)
    {
        WriteBits(value, 16);
    }

    void BitWriter::WriteU32(uint32 value)
    {
        WriteBits(value, 32);
    }

    void BitWriter::WriteU64(uint64 value)
    {
        WriteBits(value, 64);
    }

    void BitWriter::WriteS8Biased(int8 value)
    {
        WriteU8(static_cast<uint8>(static_cast<uint8>(value) + 0x80u));
    }

    void BitWriter::WriteS16Biased(int16 value)
    {
        WriteU16(static_cast<uint16>(static_cast<uint16>(value) + 0x8000u));
    }

    void BitWriter::WriteS32Biased(int32 value)
    {
        uint32 biased = static_cast<uint32>(static_cast<int64>(value) + 0x80000000LL);
        WriteU32(biased);
    }

    void BitWriter::WriteS64Biased(int64 value)
    {
        WriteU64(static_cast<uint64>(value) + 0x8000000000000000ULL);
    }

    void BitWriter::WriteFloat(float value)
    {
        uint32 raw = 0;
        std::memcpy(&raw, &value, sizeof(raw));
        WriteU32(raw);
    }

    void BitWriter::WriteDouble(double value)
    {
        uint64 raw = 0;
        std::memcpy(&raw, &value, sizeof(raw));
        WriteU64(raw);
    }

    void BitWriter::WriteFourCC(uint32 value)
    {
        WriteBits(value, 32);
    }

    void BitWriter::AlignByte()
    {
        std::size_t aligned = (_bitPos + 7) & ~static_cast<std::size_t>(7);
        if (aligned > _bitPos)
            WriteBits(0, static_cast<int>(aligned - _bitPos));
    }

    void BitWriter::WriteBytes(uint8 const* data, std::size_t len)
    {
        AlignByte();
        if (len == 0)
            return;

        std::size_t byteOff = _bitPos >> 3;
        if (_buffer.size() < byteOff + len)
            _buffer.resize(byteOff + len, 0);

        if (data)
            std::memcpy(_buffer.data() + byteOff, data, len);

        _bitPos += len * 8;
    }

    void BitWriter::WriteString(std::string const& str, int lenBits, uint32 minLen, uint32 maxLen)
    {
        uint32 maxRaw = (lenBits >= 32) ? 0xFFFFFFFFu : ((1u << lenBits) - 1u);
        uint32 limit = (maxRaw > 0xFFFFFFFFu - minLen) ? 0xFFFFFFFFu : (minLen + maxRaw);
        if (maxLen < limit)
            limit = maxLen;
        if (limit < minLen)
            limit = minLen;

        uint32 len = static_cast<uint32>(str.size());
        if (len > limit)
            len = limit;

        if (len < minLen)
        {
            WriteBits(0u, lenBits);
            std::vector<uint8> padded(minLen, 0);
            if (len > 0)
                std::memcpy(padded.data(), str.data(), len);

            WriteBytes(padded.data(), minLen);
            return;
        }

        uint32 encoded = len - minLen;
        WriteBits(encoded, lenBits);
        WriteBytes(len > 0 ? reinterpret_cast<uint8 const*>(str.data()) : nullptr, len);
    }

    void BitWriter::WritePadding(int bitCount)
    {
        if (bitCount > 0)
            WriteBits(0, bitCount);
    }

    // =========================================================================
    // BitReader
    // =========================================================================
    BitReader::BitReader(uint8 const* data, std::size_t len) : _data(data), _byteLen(len), _bitOffset(0), _incomplete(false)
    {
    }

    bool BitReader::ReadBits(int bitCount, uint64& out)
    {
        out = 0;
        if (bitCount < 0 || bitCount > 64)
            return false;

        if (bitCount == 0)
            return true;

        std::size_t remaining = static_cast<std::size_t>(bitCount);
        if (_bitOffset + remaining > _byteLen * 8)
        {
            _incomplete = true;
            return false;
        }

        while (remaining > 0)
        {
            std::size_t bytePos = _bitOffset >> 3;
            std::size_t bitOff = _bitOffset & 7;
            std::size_t avail = 8 - bitOff;
            std::size_t take = (remaining < avail) ? remaining : avail;
            uint32 mask = (1u << take) - 1u;
            uint32 chunk = (_data[bytePos] >> bitOff) & mask;
            out = (out << take) | chunk;
            _bitOffset += take;
            remaining -= take;
        }

        return true;
    }

    bool BitReader::ReadBool(bool& out)
    {
        uint64 v = 0;
        if (!ReadBits(1, v))
            return false;

        out = (v != 0);
        return true;
    }

    bool BitReader::ReadU8(uint8& out)
    {
        uint64 v = 0;
        if (!ReadBits(8, v))
            return false;

        out = static_cast<uint8>(v);
        return true;
    }

    bool BitReader::ReadU16(uint16& out)
    {
        uint64 v = 0;
        if (!ReadBits(16, v))
            return false;

        out = static_cast<uint16>(v);
        return true;
    }

    bool BitReader::ReadU32(uint32& out)
    {
        uint64 v = 0;
        if (!ReadBits(32, v))
            return false;

        out = static_cast<uint32>(v);
        return true;
    }

    bool BitReader::ReadU64(uint64& out)
    {
        return ReadBits(64, out);
    }

    bool BitReader::ReadS8Biased(int8& out)
    {
        uint8 raw = 0;
        if (!ReadU8(raw))
            return false;

        out = static_cast<int8>(raw + 0x80u);
        return true;
    }

    bool BitReader::ReadS16Biased(int16& out)
    {
        uint16 raw = 0;
        if (!ReadU16(raw))
            return false;

        out = static_cast<int16>(raw + 0x8000u);
        return true;
    }

    bool BitReader::ReadS32Biased(int32& out)
    {
        uint32 raw = 0;
        if (!ReadU32(raw))
            return false;

        out = static_cast<int32>(static_cast<int64>(raw) - 0x80000000LL);
        return true;
    }

    bool BitReader::ReadS64Biased(int64& out)
    {
        uint64 raw = 0;
        if (!ReadU64(raw))
            return false;

        out = static_cast<int64>(raw + 0x8000000000000000ULL);
        return true;
    }

    bool BitReader::ReadFloat(float& out)
    {
        uint32 raw = 0;
        if (!ReadU32(raw))
            return false;

        std::memcpy(&out, &raw, sizeof(out));
        return true;
    }

    bool BitReader::ReadDouble(double& out)
    {
        uint64 raw = 0;
        if (!ReadU64(raw))
            return false;

        std::memcpy(&out, &raw, sizeof(out));
        return true;
    }

    bool BitReader::ReadFourCC(uint32& out)
    {
        return ReadU32(out);
    }

    bool BitReader::AlignByte()
    {
        std::size_t rem = _bitOffset & 7;
        if (rem != 0)
        {
            std::size_t next = _bitOffset + (8 - rem);
            if (next > _byteLen * 8)
            {
                _incomplete = true;
                return false;
            }

            _bitOffset = next;
        }

        return true;
    }

    bool BitReader::ReadBytes(uint8* out, std::size_t len)
    {
        if (!AlignByte())
            return false;

        std::size_t bytePos = _bitOffset >> 3;
        if (bytePos + len > _byteLen)
        {
            _incomplete = true;
            return false;
        }

        if (len > 0 && out)
            std::memcpy(out, _data + bytePos, len);

        _bitOffset += len * 8;
        return true;
    }

    bool BitReader::ReadString(std::string& out, int lenBits, uint32 minLen, uint32 maxLen)
    {
        uint64 rawLen = 0;
        if (!ReadBits(lenBits, rawLen))
            return false;

        uint32 len = static_cast<uint32>(rawLen) + minLen;
        if (len > maxLen)
            return false;

        out.resize(len);
        if (len > 0)
            return ReadBytes(reinterpret_cast<uint8*>(out.data()), len);

        return AlignByte();
    }

    bool BitReader::SkipBits(int bitCount)
    {
        if (bitCount < 0)
            return false;

        if (_bitOffset + static_cast<std::size_t>(bitCount) > _byteLen * 8)
        {
            _incomplete = true;
            return false;
        }

        _bitOffset += static_cast<std::size_t>(bitCount);
        return true;
    }

    std::size_t BitReader::GetBytesConsumed() const
    {
        return (_bitOffset + 7) >> 3;
    }

    // =========================================================================
    // Frame headers & shared sub-type codecs
    // =========================================================================
    void WriteFrameHeader(BitWriter& w, uint8 channel, uint8 command)
    {
        w.WriteBits(command & 0x3F, 6);
        w.WriteBool(true);
        w.WriteBits(channel & 0x0F, 4);
    }

    bool ReadFrameHeader(BitReader& r, uint8& stickyChannel, FrameHeader& out)
    {
        uint64 cmd = 0;
        if (!r.ReadBits(6, cmd))
            return false;

        bool hasCh = false;
        if (!r.ReadBool(hasCh))
            return false;

        uint8 ch = stickyChannel;
        if (hasCh)
        {
            uint64 chVal = 0;
            if (!r.ReadBits(4, chVal))
                return false;

            ch = static_cast<uint8>(chVal);
            stickyChannel = ch;
        }

        out.Command = static_cast<uint8>(cmd);
        out.HasChannel = hasCh;
        out.Channel = ch;
        return true;
    }

    namespace
    {
        void WriteAccountFullName(BitWriter& w, AccountFullName const& fn)
        {
            w.WriteString(fn.GivenName, 8, 0, 128);
            w.WriteString(fn.Surname, 8, 0, 128);
        }

        bool ReadAccountFullName(BitReader& r, AccountFullName& fn)
        {
            return r.ReadString(fn.GivenName, 8, 0, 128) && r.ReadString(fn.Surname, 8, 0, 128);
        }

        void WriteToonFullName(BitWriter& w, ToonFullName const& tn)
        {
            w.WriteU8(tn.Region);
            w.WriteFourCC(tn.ProgramId);
            w.WriteU32(tn.Realm);
            w.WriteString(tn.Name, 7, 2, 100);
        }

        bool ReadToonFullName(BitReader& r, ToonFullName& tn)
        {
            return r.ReadU8(tn.Region) && r.ReadFourCC(tn.ProgramId) &&
                r.ReadU32(tn.Realm) && r.ReadString(tn.Name, 7, 2, 100);
        }

        void WriteToonHandle(BitWriter& w, ToonHandle const& th)
        {
            w.WritePadding(19);
            w.WriteFourCC(th.ProgramId);
            w.WriteU64(th.Id);
            w.WriteU8(th.Region);
            w.WriteU32(th.Realm);
        }

        bool ReadToonHandle(BitReader& r, ToonHandle& th)
        {
            return r.SkipBits(19) && r.ReadFourCC(th.ProgramId) &&
                r.ReadU64(th.Id) && r.ReadU8(th.Region) && r.ReadU32(th.Realm);
        }

        void WriteProfileAddress(BitWriter& w, ProfileRecordAddress const& pa)
        {
            w.WriteU32(pa.Type);
            w.WriteU64(pa.Id);
        }

        bool ReadProfileAddress(BitReader& r, ProfileRecordAddress& pa)
        {
            return r.ReadU32(pa.Type) && r.ReadU64(pa.Id);
        }

        void WriteRealmHandle(BitWriter& w, BnetRealmHandle const& rh)
        {
            w.WriteU8(rh.Site);
            w.WriteU32(rh.Realm);
            w.WritePadding(27);
            w.WriteU8(rh.Region);
        }

        bool ReadRealmHandle(BitReader& r, BnetRealmHandle& rh)
        {
            return r.ReadU8(rh.Site) && r.ReadU32(rh.Realm) &&
                r.SkipBits(27) && r.ReadU8(rh.Region);
        }

        bool ReadPlayerTarget(BitReader& r, PlayerTarget& pt)
        {
            uint64 tag = 0;
            if (!r.ReadBits(3, tag))
                return false;

            pt.TargetTag = static_cast<uint8>(tag);
            switch (pt.TargetTag)
            {
                case PlayerTarget::TAG_PRESENCE_ID:     return r.ReadU32(pt.PresenceId);
                case PlayerTarget::TAG_TOON_NAME:       return ReadToonFullName(r, pt.ToonName);
                case PlayerTarget::TAG_ACCOUNT_MAIL:    return r.ReadString(pt.AccountMail, 9, 3, 320);
                case PlayerTarget::TAG_ACCOUNT_ID:      return r.ReadU32(pt.AccountId);
                case PlayerTarget::TAG_PROFILE_ADDRESS: return ReadProfileAddress(r, pt.ProfileAddr);
                default: return false;
            }
        }

        void WritePlayerTarget(BitWriter& w, PlayerTarget const& pt)
        {
            w.WriteBits(pt.TargetTag & 7, 3);
            switch (pt.TargetTag)
            {
                case PlayerTarget::TAG_PRESENCE_ID:     w.WriteU32(pt.PresenceId); break;
                case PlayerTarget::TAG_TOON_NAME:       WriteToonFullName(w, pt.ToonName); break;
                case PlayerTarget::TAG_ACCOUNT_MAIL:    w.WriteString(pt.AccountMail, 9, 3, 320); break;
                case PlayerTarget::TAG_ACCOUNT_ID:      w.WriteU32(pt.AccountId); break;
                case PlayerTarget::TAG_PROFILE_ADDRESS: WriteProfileAddress(w, pt.ProfileAddr); break;
                default: break;
            }
        }

        void WriteFriendAddAccountBody(BitWriter& w, FriendAddAccount const& fr)
        {
            w.WriteBool(false); // op 0 = Add
            w.WriteBool(true);  // friendType 1 = Account (RealID)
            w.WriteU32(fr.AccountId);
            w.WriteU8(fr.Region);
            WriteAccountFullName(w, fr.FullName);
            WriteProfileAddress(w, fr.Profile);
            w.WriteBool(fr.HasCustomMsg);
            if (fr.HasCustomMsg)
            {
                w.WriteS32Biased(fr.CustomMsgTime);
                w.WriteString(fr.CustomMsg, 9, 0, 508);
            }

            w.WriteBool(fr.HasNote);
            if (fr.HasNote)
                w.WriteString(fr.Note, 9, 0, 508);

            w.WriteS32Biased(fr.LastOnline);
        }

        void WriteInviteAddBody(BitWriter& w, FriendInviteAdd const& inv)
        {
            w.WriteU32(inv.InviteId);
            w.WriteBool(false); // op 0 = Add
            WriteAccountFullName(w, inv.FullName);
            WriteProfileAddress(w, inv.Profile);
            w.WriteBool(inv.HasMsg);
            if (inv.HasMsg)
                w.WriteString(inv.Msg, 9, 0, 508);

            w.WriteBool(inv.PopupToast);
            w.WriteS32Biased(inv.CreatedTime);
        }

        struct WoWSpecDef
        {
            uint32 Handle;
            uint8 TypeEnum;
            bool Writable;
        };

        WoWSpecDef const kWoWSpecs[] =
        {
            { PRESENCE_FIELD_ONLINE,              PRESENCE_TYPE_U8,              false },
            { PRESENCE_FIELD_ONLINE_TIME,         PRESENCE_TYPE_S32,             false },
            { PRESENCE_FIELD_ACCOUNT_NAME,        PRESENCE_TYPE_ACCOUNT_NAME,    false },
            { PRESENCE_FIELD_ACCOUNT_ID,          PRESENCE_TYPE_U32,             false },
            { PRESENCE_FIELD_ACCOUNT_PROFILE,     PRESENCE_TYPE_PROFILE_ADDRESS, false },
            { PRESENCE_FIELD_LAST_ONLINE,         PRESENCE_TYPE_S32,             false },
            { PRESENCE_FIELD_NOTE,                PRESENCE_TYPE_STRING_LITERAL,  true  },
            { PRESENCE_FIELD_FOCUS_TIME,          PRESENCE_TYPE_S32,             true  },
            { PRESENCE_FIELD_RICH_PRESENCE,       PRESENCE_TYPE_STRING_LITERAL,  true  },
            { PRESENCE_FIELD_RICH_PRESENCE_TIME,  PRESENCE_TYPE_S32,             false },
            { PRESENCE_FIELD_CUSTOM_MESSAGE,      PRESENCE_TYPE_STRING_LITERAL,  true  },
            { PRESENCE_FIELD_CUSTOM_MESSAGE_TIME, PRESENCE_TYPE_S32,             false },
            { PRESENCE_FIELD_TOON_FULL_NAME,      PRESENCE_TYPE_TOON_FULL_NAME,  false },
            { PRESENCE_FIELD_HAS_VOICE,           PRESENCE_TYPE_BOOL,            false },
            { PRESENCE_FIELD_AFK,                 PRESENCE_TYPE_BOOL,            true  },
            { PRESENCE_FIELD_DND,                 PRESENCE_TYPE_BOOL,            true  },
            { PRESENCE_FIELD_WOW_REALM,           PRESENCE_TYPE_STRING_LITERAL,  false },
            { PRESENCE_FIELD_WOW_RACE,            PRESENCE_TYPE_STRING_LITERAL,  false },
            { PRESENCE_FIELD_WOW_CLASS,           PRESENCE_TYPE_STRING_LITERAL,  false },
            { PRESENCE_FIELD_WOW_GUILD,           PRESENCE_TYPE_STRING_LITERAL,  false },
            { PRESENCE_FIELD_WOW_LEVEL,           PRESENCE_TYPE_U8,              false },
            { PRESENCE_FIELD_WOW_ZONE,            PRESENCE_TYPE_STRING_LITERAL,  false },
            { PRESENCE_FIELD_WOW_FACTION,         PRESENCE_TYPE_U8,              false }
        };

        std::vector<uint8> EncodePresenceSlice(PresenceFieldVal const& v)
        {
            BitWriter w(64);
            switch (v.ValueTag)
            {
                case PRESENCE_TYPE_U8:                   w.WriteU8(static_cast<uint8>(v.UVal)); break;
                case PRESENCE_TYPE_S8:                   w.WriteS8Biased(static_cast<int8>(v.IVal)); break;
                case PRESENCE_TYPE_U16:                  w.WriteU16(static_cast<uint16>(v.UVal)); break;
                case PRESENCE_TYPE_S16:                  w.WriteS16Biased(static_cast<int16>(v.IVal)); break;
                case PRESENCE_TYPE_U32:                  w.WriteU32(static_cast<uint32>(v.UVal)); break;
                case PRESENCE_TYPE_S32:                  w.WriteS32Biased(static_cast<int32>(v.IVal)); break;
                case PRESENCE_TYPE_U64:                  w.WriteU64(v.UVal); break;
                case PRESENCE_TYPE_S64:                  w.WriteS64Biased(v.IVal); break;
                case PRESENCE_TYPE_FLOAT32:              w.WriteFloat(static_cast<float>(v.DVal)); break;
                case PRESENCE_TYPE_FLOAT64:              w.WriteDouble(v.DVal); break;
                case PRESENCE_TYPE_BOOL:                 w.WriteBool(v.BVal); break;
                case PRESENCE_TYPE_FOURCC:               w.WriteFourCC(v.FourCC); break;
                case PRESENCE_TYPE_STRING_LITERAL:       w.WriteString(v.SVal, 9, 0, 508); break;
                case PRESENCE_TYPE_STRING_TABLE_ENTRY:
                case PRESENCE_TYPE_IMAGE_TABLE_ENTRY:
                    w.WriteU16(v.TableOffset);
                    w.WriteU16(v.TableId);
                    break;
                case PRESENCE_TYPE_OPAQUE_DATA:
                {
                    uint32 n = static_cast<uint32>(v.Opaque.size() > 127 ? 127 : v.Opaque.size());
                    w.WriteBits(n, 7);
                    w.WriteBytes(n > 0 ? v.Opaque.data() : nullptr, n);
                    break;
                }
                case PRESENCE_TYPE_TOON_FULL_NAME:       WriteToonFullName(w, v.ToonName); break;
                case PRESENCE_TYPE_ACCOUNT_NAME:         WriteAccountFullName(w, v.AccountName); break;
                case PRESENCE_TYPE_PROFILE_ADDRESS:      WriteProfileAddress(w, v.ProfileAddr); break;
                case PRESENCE_TYPE_ACCOUNT_INFO:
                case PRESENCE_TYPE_FIELDVAL_ACCOUNT_INFO:
                    w.WriteU32(v.AccountInfoId);
                    w.WriteU8(v.AccountInfoRegion);
                    WriteAccountFullName(w, v.AccountName);
                    break;
                case PRESENCE_TYPE_TOON_HANDLE:
                case PRESENCE_TYPE_FIELDVAL_TOON_HANDLE: WriteToonHandle(w, v.ToonId); break;
                case PRESENCE_TYPE_FIELDVAL_GAME_ACCOUNT:
                    w.WriteU8(v.GameAcctRegion);
                    w.WriteFourCC(v.GameAcctProgram);
                    w.WriteU32(v.GameAcctId);
                    break;
                case PRESENCE_TYPE_FIELDVAL_ACCOUNT_ID:  w.WriteU32(static_cast<uint32>(v.UVal)); break;
                case PRESENCE_TYPE_FIELDVAL_ACHIEVEMENT:
                    w.WriteU64(v.AchievementId);
                    w.WriteS32Biased(v.AchievementCompletion);
                    break;
                default: break;
            }

            return w.TakeBuffer();
        }
    }

    // =========================================================================
    // C2S Decoders
    // =========================================================================
    bool DecodeC2S_AuthLgon(BitReader& r, AuthLgonC2S& out)
    {
        out = AuthLgonC2S{};
        if (!r.ReadFourCC(out.Header.Program) || !r.ReadFourCC(out.Header.Platform) || !r.ReadFourCC(out.Header.Locale))
            return false;

        uint64 vCount = 0;
        if (!r.ReadBits(6, vCount))
            return false;

        out.Header.Versions.resize(static_cast<std::size_t>(vCount));
        for (uint64 i = 0; i < vCount; ++i)
        {
            VersionEntry& v = out.Header.Versions[static_cast<std::size_t>(i)];
            if (!r.ReadFourCC(v.Program) || !r.ReadFourCC(v.Component) || !r.ReadU32(v.Build))
                return false;
        }

        if (!r.ReadBool(out.HasEmail))
            return false;

        if (out.HasEmail)
            if (!r.ReadString(out.Email, 9, 3, 320))
                return false;

        return true;
    }

    bool DecodeC2S_AuthRecn(BitReader& r, AuthRecnC2S& out)
    {
        out = AuthRecnC2S{};
        if (!r.ReadFourCC(out.Header.Program) || !r.ReadFourCC(out.Header.Platform) || !r.ReadFourCC(out.Header.Locale))
            return false;

        uint64 vCount = 0;
        if (!r.ReadBits(6, vCount))
            return false;

        out.Header.Versions.resize(static_cast<std::size_t>(vCount));
        for (uint64 i = 0; i < vCount; ++i)
        {
            VersionEntry& v = out.Header.Versions[static_cast<std::size_t>(i)];
            if (!r.ReadFourCC(v.Program) || !r.ReadFourCC(v.Component) || !r.ReadU32(v.Build))
                return false;
        }

        if (!r.ReadString(out.Email, 9, 3, 320))
            return false;

        if (!r.ReadU8(out.GameAccountRegion))
            return false;

        if (!r.ReadString(out.GameAccountName, 5, 1, 32))
            return false;

        return true;
    }

    bool DecodeC2S_AuthPrf(BitReader& r, AuthPrfC2S& out)
    {
        out.Responses.clear();
        uint64 count = 0;
        if (!r.ReadBits(3, count) || count > 4)
            return false;

        out.Responses.resize(static_cast<std::size_t>(count));
        for (uint64 i = 0; i < count; ++i)
        {
            if (!r.SkipBits(28))
                return false;

            uint64 len = 0;
            if (!r.ReadBits(11, len) || len > 1024)
                return false;

            std::vector<uint8>& dst = out.Responses[static_cast<std::size_t>(i)];
            dst.resize(static_cast<std::size_t>(len));
            if (len > 0)
            {
                if (!r.ReadBytes(dst.data(), static_cast<std::size_t>(len)))
                    return false;
            }
            else if (!r.AlignByte())
            {
                return false;
            }
        }

        return true;
    }

    bool DecodeC2S_WoWRJnRq(BitReader& r, uint32& outClientSalt, BnetRealmHandle& outRealm)
    {
        return r.ReadU32(outClientSalt) && ReadRealmHandle(r, outRealm);
    }

    bool DecodeC2S_WoWRJnMu(BitReader& r, uint32& outClientSalt)
    {
        return r.SkipBits(9) && r.ReadU32(outClientSalt);
    }

    bool DecodeC2S_FrndFrIn(BitReader& r, bool& isRealId, PlayerTarget& target, bool& hasNote,
        std::string& note, uint32& token)
    {
        if (!r.ReadBool(isRealId) || !ReadPlayerTarget(r, target) || !r.ReadBool(hasNote))
            return false;

        if (hasNote && !r.ReadString(note, 9, 0, 508))
            return false;

        return r.ReadU32(token);
    }

    bool DecodeC2S_FrndFrRs(BitReader& r, uint32& inviteId, bool& decline, bool& hasNote, std::string& note)
    {
        // Exact stock 2010 Battle.net.dll layout (0x1f85a0 -> 0x1f8490 -> 0x1f2ee0):
        //   1-bit choice (0=Accept, 1=Decline) -> if Accept: optional note -> u32 inviteId
        hasNote = false;
        note.clear();
        if (!r.ReadBool(decline))
            return false;

        if (!decline)
        {
            if (!r.ReadBool(hasNote))
                return false;

            if (hasNote && !r.ReadString(note, 9, 0, 508))
                return false;
        }

        return r.ReadU32(inviteId);
    }

    bool DecodeC2S_FrndFrRm(BitReader& r, bool& isChar, uint32& accountId, ToonHandle& toon)
    {
        if (!r.ReadBool(isChar))
            return false;

        return isChar ? ReadToonHandle(r, toon) : r.ReadU32(accountId);
    }

    bool DecodeC2S_FrndFNot(BitReader& r, bool& isChar, uint32& accountId, ToonHandle& toon, std::string& note)
    {
        if (!r.ReadBool(isChar))
            return false;

        if (isChar)
        {
            if (!ReadToonHandle(r, toon))
                return false;
        }
        else if (!r.ReadU32(accountId))
        {
            return false;
        }

        return r.ReadString(note, 9, 0, 508);
    }

    bool DecodeC2S_FrndBlAdOrRm(BitReader& r, PlayerTarget& target)
    {
        return ReadPlayerTarget(r, target);
    }

    bool DecodeC2S_FrndGFFr(BitReader& r, uint32& accountId, uint32& token)
    {
        return r.ReadU32(accountId) && r.ReadU32(token);
    }

    bool DecodeC2S_FrndSnTokenOnly(BitReader& r, uint32& token)
    {
        return r.ReadU32(token);
    }

    bool DecodeC2S_FrndSnCn(BitReader& r, uint32& token, std::string& username, std::vector<uint8>& passwordBlob)
    {
        if (!r.ReadU32(token) || !r.ReadString(username, 9, 0, 400))
            return false;

        uint64 pLen = 0;
        if (!r.ReadBits(7, pLen) || pLen > 100)
            return false;

        passwordBlob.resize(static_cast<std::size_t>(pLen));
        return pLen > 0 ? r.ReadBytes(passwordBlob.data(), static_cast<std::size_t>(pLen)) : r.AlignByte();
    }

    bool DecodeC2S_PresUpdt(BitReader& r, uint32& handle, uint32& presenceId, PresenceFieldVal& val)
    {
        val = PresenceFieldVal{};
        if (!r.ReadU32(handle) || !r.ReadU32(presenceId))
            return false;

        uint64 tag = 0;
        if (!r.ReadBits(5, tag))
            return false;

        val.ValueTag = static_cast<uint8>(tag);
        switch (val.ValueTag)
        {
            case PRESENCE_TYPE_UNKNOWN: return true;
            case PRESENCE_TYPE_U8:
            {
                uint8 v = 0;
                if (!r.ReadU8(v))
                    return false;

                val.UVal = v;
                return true;
            }
            case PRESENCE_TYPE_S8:
            {
                int8 v = 0;
                if (!r.ReadS8Biased(v))
                    return false;

                val.IVal = v;
                return true;
            }
            case PRESENCE_TYPE_U16:
            {
                uint16 v = 0;
                if (!r.ReadU16(v))
                    return false;

                val.UVal = v;
                return true;
            }
            case PRESENCE_TYPE_S16:
            {
                int16 v = 0;
                if (!r.ReadS16Biased(v))
                    return false;

                val.IVal = v;
                return true;
            }
            case PRESENCE_TYPE_U32:
            {
                uint32 v = 0;
                if (!r.ReadU32(v))
                    return false;

                val.UVal = v;
                return true;
            }
            case PRESENCE_TYPE_S32:
            {
                int32 v = 0;
                if (!r.ReadS32Biased(v))
                    return false;

                val.IVal = v;
                return true;
            }
            case PRESENCE_TYPE_U64: return r.ReadU64(val.UVal);
            case PRESENCE_TYPE_S64:
            {
                int64 v = 0;
                if (!r.ReadS64Biased(v))
                    return false;

                val.IVal = v;
                return true;
            }
            case PRESENCE_TYPE_FLOAT32:
            {
                float v = 0.0f;
                if (!r.ReadFloat(v))
                    return false;

                val.DVal = v;
                return true;
            }
            case PRESENCE_TYPE_FLOAT64: return r.ReadDouble(val.DVal);
            case PRESENCE_TYPE_BOOL: return r.ReadBool(val.BVal);
            case PRESENCE_TYPE_FOURCC: return r.ReadFourCC(val.FourCC);
            case PRESENCE_TYPE_STRING_LITERAL: return r.ReadString(val.SVal, 9, 0, 508);
            case PRESENCE_TYPE_STRING_TABLE_ENTRY:
            case PRESENCE_TYPE_IMAGE_TABLE_ENTRY:
                // Stock 0x1f0c70: offset (+2) before tableId (+0)
                return r.ReadU16(val.TableOffset) && r.ReadU16(val.TableId);
            case PRESENCE_TYPE_OPAQUE_DATA:
            {
                uint64 n = 0;
                if (!r.ReadBits(7, n))
                    return false;

                val.Opaque.resize(static_cast<std::size_t>(n));
                return n > 0 ? r.ReadBytes(val.Opaque.data(), static_cast<std::size_t>(n)) : r.AlignByte();
            }
            case PRESENCE_TYPE_TOON_FULL_NAME: return ReadToonFullName(r, val.ToonName);
            case PRESENCE_TYPE_ACCOUNT_NAME: return ReadAccountFullName(r, val.AccountName);
            case PRESENCE_TYPE_PROFILE_ADDRESS: return ReadProfileAddress(r, val.ProfileAddr);
            case PRESENCE_TYPE_FIELDVAL_ACCOUNT_INFO:
                return r.ReadU32(val.AccountInfoId) && r.ReadU8(val.AccountInfoRegion) && ReadAccountFullName(r, val.AccountName);
            case PRESENCE_TYPE_FIELDVAL_TOON_HANDLE: return ReadToonHandle(r, val.ToonId);
            case PRESENCE_TYPE_FIELDVAL_GAME_ACCOUNT:
                return r.ReadU8(val.GameAcctRegion) && r.ReadFourCC(val.GameAcctProgram) && r.ReadU32(val.GameAcctId);
            case PRESENCE_TYPE_FIELDVAL_ACCOUNT_ID:
            {
                uint32 v = 0;
                if (!r.ReadU32(v))
                    return false;

                val.UVal = v;
                return true;
            }
            case PRESENCE_TYPE_FIELDVAL_ACHIEVEMENT:
                return r.ReadU64(val.AchievementId) && r.ReadS32Biased(val.AchievementCompletion);
            case PRESENCE_TYPE_FIELDVAL_MMQ:
                return r.ReadU8(val.GameAcctRegion) && r.ReadFourCC(val.GameAcctProgram) &&
                    r.ReadU32(val.GameAcctId) && r.ReadU16(val.MmqVersion);
            default: return false;
        }
    }

    bool DecodeC2S_ChatWhsp(BitReader& r, PlayerTarget& target, std::string& message)
    {
        return ReadPlayerTarget(r, target) && r.ReadString(message, 10, 0, 1020);
    }

    bool DecodeC2S_ChatCCIn(BitReader& r, uint32& token, uint8& channelType, PlayerTarget& target1,
        uint32& target2OrFlags)
    {
        if (!r.ReadU32(token))
            return false;

        uint64 ct = 0;
        if (!r.ReadBits(2, ct))
            return false;

        channelType = static_cast<uint8>(ct);
        return ReadPlayerTarget(r, target1) && r.ReadU32(target2OrFlags);
    }

    bool DecodeC2S_ChatCInv(BitReader& r, PlayerTarget& target, uint32& token, uint8& channelIndex)
    {
        if (!r.SkipBits(10) || !ReadPlayerTarget(r, target) || !r.ReadU32(token))
            return false;

        uint64 ch = 0;
        if (!r.ReadBits(3, ch))
            return false;

        channelIndex = static_cast<uint8>(ch);
        return true;
    }

    bool DecodeC2S_ChatCLea(BitReader& r, uint8& channelIndex)
    {
        uint64 ch = 0;
        if (!r.ReadBits(3, ch))
            return false;

        channelIndex = static_cast<uint8>(ch);
        return true;
    }

    bool DecodeC2S_ChatCMsg(BitReader& r, std::string& message, uint8& channelIndex)
    {
        if (!r.SkipBits(20) || !r.ReadString(message, 10, 0, 1020))
            return false;

        uint64 ch = 0;
        if (!r.ReadBits(3, ch))
            return false;

        channelIndex = static_cast<uint8>(ch);
        return true;
    }

    bool DecodeC2S_ChatCSpm(BitReader& r, PlayerTarget& target)
    {
        return ReadPlayerTarget(r, target);
    }

    bool DecodeC2S_SuppCmpl(BitReader& r, uint8& code, bool& hasNote, std::string& note,
        bool& isPlayerTarget, PlayerTarget& target)
    {
        code = 0;
        hasNote = false;
        note.clear();
        isPlayerTarget = false;
        target = PlayerTarget{};

        if (!r.ReadU8(code) || !r.ReadBool(hasNote))
            return false;

        // Battlenet::Support::ComplaintNote = BSN::String<0, 127> -> UTF-8 bytes 0..508 (9 bits)
        if (hasNote && !r.ReadString(note, 9, 0, 508))
            return false;

        bool targetTag = false;
        if (!r.ReadBool(targetTag))
            return false;

        isPlayerTarget = !targetTag;
        if (isPlayerTarget)
            return ReadPlayerTarget(r, target);

        // Target choice 1 = S2Map::Handle { u32 m_id, u32 m_version }
        uint32 mapId = 0;
        uint32 mapVersion = 0;
        return r.ReadU32(mapId) && r.ReadU32(mapVersion);
    }

    bool DecodeC2S_CachSvRq(BitReader& r, uint32& token, uint32& usageFourCC, uint32& regionFourCC)
    {
        return r.ReadU32(token) && r.ReadFourCC(usageFourCC) && r.ReadFourCC(regionFourCC);
    }

    bool DecodeC2S_CachCnRq(BitReader& r, uint32& token, std::array<uint8, 40>& handle)
    {
        return r.ReadU32(token) && r.ReadBytes(handle.data(), handle.size());
    }

    bool DecodeC2S_CachNews(BitReader& r, uint32& token, uint8& maxItems, bool& hasRefTime, int32& refTime,
        uint8& direction, uint32& channelFourCC, uint32& itemNameFourCC)
    {
        uint64 rawMax = 0;
        uint64 rawDir = 0;
        refTime = 0;
        if (!r.ReadU32(token) || !r.ReadBits(6, rawMax) || rawMax >= 50)
            return false;

        maxItems = static_cast<uint8>(rawMax + 1);
        if (!r.ReadBool(hasRefTime))
            return false;

        if (hasRefTime && !r.ReadS32Biased(refTime))
            return false;

        if (!r.ReadBits(1, rawDir) || !r.ReadFourCC(channelFourCC) || !r.ReadFourCC(itemNameFourCC))
            return false;

        direction = static_cast<uint8>(rawDir);
        return true;
    }

    // =========================================================================
    // S2C Builders
    // =========================================================================
    std::vector<uint8> BuildS2C_ConnNul()
    {
        BitWriter w(4);
        WriteFrameHeader(w, CH_CONN, CONN_NUL);
        return w.TakeBuffer();
    }

    std::vector<uint8> BuildS2C_ConnBoom(uint16 errorCode)
    {
        BitWriter w(8);
        WriteFrameHeader(w, CH_CONN, CONN_BOOM);
        w.WriteU16(errorCode);
        return w.TakeBuffer();
    }

    std::vector<uint8> BuildS2C_ConnSVer(uint32 serverVersion)
    {
        BitWriter w(8);
        WriteFrameHeader(w, CH_CONN, CONN_SVER);
        w.WriteU32(serverVersion);
        return w.TakeBuffer();
    }

    std::vector<uint8> BuildS2C_ConnStun(uint32 ip1, uint16 port1, uint32 ip2, uint16 port2)
    {
        BitWriter w(16);
        WriteFrameHeader(w, CH_CONN, CONN_STUN);
        w.WriteU32(ip1);
        w.WriteU16(port1);
        w.WriteU32(ip2);
        w.WriteU16(port2);
        return w.TakeBuffer();
    }

    std::vector<uint8> BuildS2C_AuthPrfSingle(std::array<uint8, 32> const& moduleHash, std::vector<uint8> const& data)
    {
        BitWriter w(64 + data.size());
        WriteFrameHeader(w, CH_AUTH, AUTH_PRF);
        w.WriteBits(1, 3);
        uint8 header[40] = {};
        header[0] = 'a';
        header[1] = 'u';
        header[2] = 't';
        header[3] = 'h';
        header[4] = 0;
        header[5] = 'W';
        header[6] = 'i';
        header[7] = 'n';
        std::memcpy(header + 8, moduleHash.data(), 32);
        w.WriteBytes(header, sizeof(header));
        uint32 len = static_cast<uint32>(data.size() > 1023 ? 1023 : data.size());
        w.WriteBits(len, 10);
        w.WriteBytes(len > 0 ? data.data() : nullptr, len);
        return w.TakeBuffer();
    }

    std::vector<uint8> BuildS2C_AuthLgonSuccess(uint32 pingTimeoutMs, AccountFullName const& fullName,
        uint32 accountId, uint8 accountRegion, uint64 accountFlags, uint8 gameAccountRegion,
        std::string const& gameAccountName, uint64 gameAccountFlags, uint32 failedLogins)
    {
        BitWriter w(128);
        WriteFrameHeader(w, CH_AUTH, AUTH_LGON);
        w.WriteBool(false); // choice 0 = Success
        w.WriteBits(0, 3);  // moduleCount = 0
        w.WriteU32(pingTimeoutMs);
        WriteAccountFullName(w, fullName);
        w.WriteU32(accountId);
        w.WriteU8(accountRegion);
        w.WriteU64(accountFlags);
        w.WriteU8(gameAccountRegion);
        w.WriteString(gameAccountName, 5, 1, 32);
        w.WriteU64(gameAccountFlags);
        w.WriteU32(failedLogins);
        return w.TakeBuffer();
    }

    std::vector<uint8> BuildS2C_AuthLgonFailure(uint16 errorCode, int32 waitTime)
    {
        BitWriter w(20);
        WriteFrameHeader(w, CH_AUTH, AUTH_LGON);
        w.WriteBool(true);  // choice 1 = Failure
        w.WriteBool(false); // hasModule = 0
        w.WriteBits(BNET_AUTH_FAIL_ERROR, 2);
        w.WriteU16(errorCode);
        w.WriteS32Biased(waitTime);
        return w.TakeBuffer();
    }

    std::vector<uint8> BuildS2C_AuthRecnSuccess(uint32 pingTimeoutMs)
    {
        BitWriter w(16);
        WriteFrameHeader(w, CH_AUTH, AUTH_RECN);
        w.WriteBool(false); // choice 0 = Success
        w.WriteBits(0, 3);  // moduleCount = 0
        w.WriteU32(pingTimeoutMs);
        return w.TakeBuffer();
    }

    std::vector<uint8> BuildS2C_AuthRecnFailure(uint16 errorCode, int32 waitTime)
    {
        BitWriter w(20);
        WriteFrameHeader(w, CH_AUTH, AUTH_RECN);
        w.WriteBool(true);  // choice 1 = Failure
        w.WriteBool(false); // hasModule = 0
        w.WriteBits(BNET_AUTH_FAIL_ERROR, 2);
        w.WriteU16(errorCode);
        w.WriteS32Biased(waitTime);
        return w.TakeBuffer();
    }

    std::vector<uint8> BuildS2C_WoWRSbRsSuccess(std::vector<std::pair<BnetRealmHandle, uint16>> const& toonCounts)
    {
        BitWriter w(64);
        WriteFrameHeader(w, CH_WOWR, WOWR_SBRS);
        w.WritePadding(21);
        w.WriteBool(false); // choice 0 = Success
        uint32 n = static_cast<uint32>(toonCounts.size() > 64 ? 64 : toonCounts.size());
        w.WriteBits(n, 7);
        for (uint32 i = 0; i < n; ++i)
        {
            w.WriteU16(toonCounts[i].second);
            WriteRealmHandle(w, toonCounts[i].first);
        }

        return w.TakeBuffer();
    }

    std::vector<uint8> BuildS2C_WoWRUpd(BnetRealmInfo const& realm)
    {
        BitWriter w(128);
        WriteFrameHeader(w, CH_WOWR, WOWR_UPD);
        WriteRealmHandle(w, realm.Id);
        w.WriteBool(true); // choice 1 = Update
        w.WriteU8(realm.StateFlags);
        w.WriteBool(true); // hasPrivilegedData
        w.WriteString(realm.Version, 5, 0, 23);
        w.WriteU32(realm.ConfigId);
        w.WriteU32(realm.IPv4HostOrder);
        w.WriteU16(realm.Port);
        w.WriteS32Biased(realm.Type);
        w.WriteU32(realm.Category);
        w.WriteFloat(realm.Population);
        w.WritePadding(27);
        w.WriteU8(realm.InfoFlags);
        w.WriteString(realm.Name, 10, 0, 1020);
        return w.TakeBuffer();
    }

    std::vector<uint8> BuildS2C_WoWRComp()
    {
        BitWriter w(4);
        WriteFrameHeader(w, CH_WOWR, WOWR_COMP);
        return w.TakeBuffer();
    }

    std::vector<uint8> BuildS2C_WoWRJnRsSuccess(uint32 serverSalt, uint32 ipv4HostOrder, uint16 port)
    {
        BitWriter w(16);
        WriteFrameHeader(w, CH_WOWR, WOWR_JNRS);
        w.WriteBool(false); // choice 0 = Success
        w.WriteU32(serverSalt);
        w.WriteU32(ipv4HostOrder);
        w.WriteU16(port);
        return w.TakeBuffer();
    }

    std::vector<uint8> BuildS2C_WoWRJnRsFailure(uint8 reasonCode)
    {
        BitWriter w(8);
        WriteFrameHeader(w, CH_WOWR, WOWR_JNRS);
        w.WriteBool(true); // choice 1 = Failure
        w.WriteU8(reasonCode);
        return w.TakeBuffer();
    }

    std::vector<uint8> BuildS2C_WoWRTRdy(ToonFullName const& toonInfo, ProfileRecordAddress const& presenceRecord,
        ToonHandle const& entityId)
    {
        BitWriter w(64);
        WriteFrameHeader(w, CH_WOWR, WOWR_TRDY);
        WriteToonFullName(w, toonInfo);
        WriteProfileAddress(w, presenceRecord);
        WriteToonHandle(w, entityId);
        return w.TakeBuffer();
    }

    std::vector<uint8> BuildS2C_WoWRTLog()
    {
        BitWriter w(4);
        WriteFrameHeader(w, CH_WOWR, WOWR_TLOG);
        return w.TakeBuffer();
    }

    std::vector<uint8> BuildS2C_FrndFLstInit(std::vector<FriendAddAccount> const& friends)
    {
        BitWriter w(256);
        WriteFrameHeader(w, CH_FRND, FRND_FLST);
        w.WriteBool(true);
        w.WriteBool(true);
        uint32 n = static_cast<uint32>(friends.size() > 64 ? 64 : friends.size());
        w.WriteBits(n, 7);
        for (uint32 i = 0; i < n; ++i)
            WriteFriendAddAccountBody(w, friends[i]);

        return w.TakeBuffer();
    }

    std::vector<uint8> BuildS2C_FrndFLstAddAccount(FriendAddAccount const& fr)
    {
        BitWriter w(128);
        WriteFrameHeader(w, CH_FRND, FRND_FLST);
        w.WriteBool(false);
        w.WriteBits(1, 7);
        WriteFriendAddAccountBody(w, fr);
        return w.TakeBuffer();
    }

    std::vector<uint8> BuildS2C_FrndFLstRemoveAccount(uint32 accountId)
    {
        BitWriter w(16);
        WriteFrameHeader(w, CH_FRND, FRND_FLST);
        w.WriteBool(false);
        w.WriteBits(1, 7);
        w.WriteBool(true);  // op 1 = Remove
        w.WriteBool(false); // friendType 0 = Account
        w.WriteU32(accountId);
        return w.TakeBuffer();
    }

    std::vector<uint8> BuildS2C_FrndFrInInit(std::vector<FriendInviteAdd> const& invites)
    {
        BitWriter w(128);
        WriteFrameHeader(w, CH_FRND, FRND_FRIN);
        w.WriteBool(true);
        w.WriteBool(true);
        uint32 n = static_cast<uint32>(invites.size() > 100 ? 100 : invites.size());
        w.WriteBits(n, 7);
        for (uint32 i = 0; i < n; ++i)
            WriteInviteAddBody(w, invites[i]);

        return w.TakeBuffer();
    }

    std::vector<uint8> BuildS2C_FrndFrInAdd(FriendInviteAdd const& inv)
    {
        BitWriter w(128);
        WriteFrameHeader(w, CH_FRND, FRND_FRIN);
        w.WriteBool(false);
        w.WriteBits(1, 7);
        WriteInviteAddBody(w, inv);
        return w.TakeBuffer();
    }

    std::vector<uint8> BuildS2C_FrndFrInRemove(uint32 inviteId)
    {
        BitWriter w(16);
        WriteFrameHeader(w, CH_FRND, FRND_FRIN);
        w.WriteBool(false);
        w.WriteBits(1, 7);
        w.WriteU32(inviteId);
        w.WriteBool(true); // op 1 = Remove
        return w.TakeBuffer();
    }

    std::vector<uint8> BuildS2C_FrndFrRe(uint32 token, uint16 resultCode)
    {
        BitWriter w(16);
        WriteFrameHeader(w, CH_FRND, FRND_FRRE);
        w.WriteBool(false);
        w.WriteBool(false);
        w.WriteU32(token);
        w.WriteU16(resultCode);
        return w.TakeBuffer();
    }

    std::vector<uint8> BuildS2C_FrndBLstInit(std::vector<std::pair<uint32, AccountFullName>> const& ridBlocks)
    {
        BitWriter w(128);
        WriteFrameHeader(w, CH_FRND, FRND_BLST);
        uint32 n = static_cast<uint32>(ridBlocks.size() > 64 ? 64 : ridBlocks.size());
        w.WriteBits(n, 7);
        for (uint32 i = 0; i < n; ++i)
        {
            w.WriteBool(false); // Add
            w.WriteBool(true);  // AccountInfo
            w.WriteU32(ridBlocks[i].first);
            w.WriteBool(true);
            WriteAccountFullName(w, ridBlocks[i].second);
        }

        w.WriteBool(true);
        w.WriteBool(true);
        return w.TakeBuffer();
    }

    std::vector<uint8> BuildS2C_FrndBLstAddAccount(uint32 accountId, AccountFullName const& fullName)
    {
        BitWriter w(64);
        WriteFrameHeader(w, CH_FRND, FRND_BLST);
        w.WriteBits(1, 7);
        w.WriteBool(false); // Add
        w.WriteBool(true);  // AccountInfo
        w.WriteU32(accountId);
        w.WriteBool(true);
        WriteAccountFullName(w, fullName);
        w.WriteBool(false); // hasInitComplete = false
        return w.TakeBuffer();
    }

    std::vector<uint8> BuildS2C_FrndBLstRemoveAccount(uint32 accountId)
    {
        BitWriter w(16);
        WriteFrameHeader(w, CH_FRND, FRND_BLST);
        w.WriteBits(1, 7);
        w.WriteBool(true);  // Remove
        w.WriteBool(true);  // AccountInfo
        w.WriteU32(accountId);
        w.WriteBool(false); // hasFullName = false
        w.WriteBool(false); // hasInitComplete = false
        return w.TakeBuffer();
    }

    std::vector<uint8> BuildS2C_FrndBLstAddToon(ToonFullName const& toonName)
    {
        BitWriter w(64);
        WriteFrameHeader(w, CH_FRND, FRND_BLST);
        w.WriteBits(1, 7);
        w.WriteBool(false); // Add
        w.WriteBool(false); // ToonName
        WriteToonFullName(w, toonName);
        w.WriteBool(false); // hasInitComplete = false
        return w.TakeBuffer();
    }

    std::vector<uint8> BuildS2C_FrndBLstRemoveToon(ToonFullName const& toonName)
    {
        BitWriter w(64);
        WriteFrameHeader(w, CH_FRND, FRND_BLST);
        w.WriteBits(1, 7);
        w.WriteBool(true);  // Remove
        w.WriteBool(false); // ToonName
        WriteToonFullName(w, toonName);
        w.WriteBool(false); // hasInitComplete = false
        return w.TakeBuffer();
    }

    std::vector<uint8> BuildS2C_FrndBlAF(uint16 errorCode)
    {
        BitWriter w(8);
        WriteFrameHeader(w, CH_FRND, FRND_BLAF);
        w.WriteU16(errorCode);
        return w.TakeBuffer();
    }

    std::vector<uint8> BuildS2C_FrndFrFr(uint32 token, uint16 resultCode,
        std::vector<std::pair<uint32, AccountFullName>> const& friends)
    {
        BitWriter w(128);
        WriteFrameHeader(w, CH_FRND, FRND_FRFR);
        uint32 n = static_cast<uint32>(friends.size() > 100 ? 100 : friends.size());
        w.WriteBits(n, 7);
        for (uint32 i = 0; i < n; ++i)
        {
            w.WriteU32(friends[i].first);
            WriteAccountFullName(w, friends[i].second);
        }

        w.WriteU16(resultCode);
        w.WriteU32(token);
        return w.TakeBuffer();
    }

    std::vector<uint8> BuildS2C_FrndSnFr(uint32 token, uint16 errorCode)
    {
        BitWriter w(16);
        WriteFrameHeader(w, CH_FRND, FRND_SNFR);
        w.WriteU32(token);
        w.WriteU16(errorCode);
        w.WriteBits(0, 7); // count = 0
        return w.TakeBuffer();
    }

    std::vector<uint8> BuildS2C_FrndSnCr(uint32 token, uint16 errorCode)
    {
        BitWriter w(12);
        WriteFrameHeader(w, CH_FRND, FRND_SNCR);
        w.WriteU32(token);
        w.WriteU16(errorCode);
        return w.TakeBuffer();
    }

    std::vector<uint8> BuildS2C_FrndSnDr(uint32 token, uint16 errorCode)
    {
        BitWriter w(12);
        WriteFrameHeader(w, CH_FRND, FRND_SNDR);
        w.WriteU32(token);
        w.WriteU16(errorCode);
        return w.TakeBuffer();
    }

    std::vector<uint8> BuildS2C_FrndScCr(uint32 token, uint16 errorCode, bool connected)
    {
        BitWriter w(12);
        WriteFrameHeader(w, CH_FRND, FRND_SCCR);
        w.WriteU32(token);
        w.WriteU16(errorCode);
        w.WriteBool(connected);
        return w.TakeBuffer();
    }

    std::vector<uint8> BuildS2C_PresSpecAllWoW()
    {
        BitWriter w(256);
        WriteFrameHeader(w, CH_PRES, PRES_SPEC);
        constexpr uint32 kCount = static_cast<uint32>(sizeof(kWoWSpecs) / sizeof(kWoWSpecs[0]));
        w.WriteBits(kCount, 7);
        for (uint32 i = 0; i < kCount; ++i)
        {
            w.WriteU8(kWoWSpecs[i].TypeEnum);
            w.WriteBool(false);                 // ephemeral
            w.WriteBool(!kWoWSpecs[i].Writable); // serverOnly
            w.WriteBool(kWoWSpecs[i].Writable);  // writable
            w.WriteBool(true);                  // variable size
            w.WriteBool(false);                 // clientOnly
            w.WriteU32(kWoWSpecs[i].Handle);
        }

        return w.TakeBuffer();
    }

    std::vector<uint8> BuildS2C_PresUpdt(uint32 idLocal, uint32 idMaster, uint8 online,
        std::vector<std::pair<uint32, PresenceFieldVal>> const& fields,
        std::vector<uint32> const& clearedHandles)
    {
        std::vector<uint8> blob;
        std::vector<uint32> handles;
        std::vector<uint16> varSizes;

        for (auto const& kv : fields)
        {
            if (handles.size() >= 15)
                break;

            std::vector<uint8> slice = EncodePresenceSlice(kv.second);
            if (blob.size() + slice.size() > 1024)
                break;

            handles.push_back(kv.first);
            varSizes.push_back(static_cast<uint16>(slice.size()));
            blob.insert(blob.end(), slice.begin(), slice.end());
        }

        BitWriter w(128 + blob.size());
        WriteFrameHeader(w, CH_PRES, PRES_UPDT);
        w.WriteBool(false); // hasLevel0
        w.WriteBits(static_cast<uint32>(blob.size()), 11);
        w.WriteBytes(blob.empty() ? nullptr : blob.data(), blob.size());
        w.WriteBits(static_cast<uint32>(handles.size()), 4);
        for (uint32 h : handles)
            w.WriteU32(h);

        w.WriteBits(static_cast<uint32>(varSizes.size()), 4);
        for (uint16 s : varSizes)
            w.WriteU16(s);

        uint32 cCount = static_cast<uint32>(clearedHandles.size() > 15 ? 15 : clearedHandles.size());
        w.WriteBits(cCount, 4);
        for (uint32 i = 0; i < cCount; ++i)
            w.WriteU32(clearedHandles[i]);

        w.WriteBool(false); // serverOnly
        w.WriteU8(online);
        w.WriteU32(idMaster);
        w.WriteU32(idLocal);
        return w.TakeBuffer();
    }

    std::vector<uint8> BuildS2C_PresPrSt(std::vector<std::pair<uint8, uint64>> const& stats)
    {
        BitWriter w(64);
        WriteFrameHeader(w, CH_PRES, PRES_PRST);
        uint32 n = static_cast<uint32>(stats.size() > 15 ? 15 : stats.size());
        w.WriteBits(n, 4);
        for (uint32 i = 0; i < n; ++i)
        {
            w.WriteBits(stats[i].first & 7, 3);
            w.WriteU64(stats[i].second);
        }

        return w.TakeBuffer();
    }

    std::vector<uint8> BuildS2C_ChatWhsp(std::string const& message, ToonFullName const& sender)
    {
        BitWriter w(128);
        WriteFrameHeader(w, CH_CHAT, CHAT_WHSP);
        w.WriteString(message, 10, 0, 1020);
        WriteToonFullName(w, sender);
        return w.TakeBuffer();
    }

    std::vector<uint8> BuildS2C_ChatWUnd(uint16 errorCode, PlayerTarget const& target)
    {
        BitWriter w(64);
        WriteFrameHeader(w, CH_CHAT, CHAT_WUND);
        w.WriteU16(errorCode);
        WritePlayerTarget(w, target);
        return w.TakeBuffer();
    }

    std::vector<uint8> BuildS2C_ChatCJoiSuccess(uint32 memberHandle, uint8 channelIndex, uint8 channelType,
        bool hasToken, uint32 token)
    {
        BitWriter w(32);
        WriteFrameHeader(w, CH_CHAT, CHAT_CJOI);
        w.WriteBool(false); // choice 0 = Success
        w.WriteU32(memberHandle);
        w.WriteBits(channelIndex & 7, 3);
        w.WriteU32(0); // voiceInstance
        w.WriteU32(0); // voiceLabel
        w.WriteBits(channelType & 3, 2);
        w.WriteBool(false); // hasName
        w.WriteBool(false); // hasWelcomeMsg
        w.WriteBool(false); // hasInviter
        w.WriteBool(hasToken);
        if (hasToken)
            w.WriteU32(token);

        return w.TakeBuffer();
    }

    std::vector<uint8> BuildS2C_ChatCJoiFailure(uint16 reason, uint8 channelType, bool hasToken, uint32 token)
    {
        BitWriter w(16);
        WriteFrameHeader(w, CH_CHAT, CHAT_CJOI);
        w.WriteBool(true); // choice 1 = Failed
        w.WriteU16(reason);
        w.WriteBool(true); // hasChannelType
        w.WriteBits(channelType & 3, 2);
        w.WriteBool(hasToken);
        if (hasToken)
            w.WriteU32(token);

        return w.TakeBuffer();
    }

    std::vector<uint8> BuildS2C_ChatCIfl(uint16 errorCode, uint32 token, uint8 channelIndex)
    {
        BitWriter w(16);
        WriteFrameHeader(w, CH_CHAT, CHAT_CIFL);
        w.WriteU16(errorCode);
        w.WritePadding(12);
        w.WriteU32(token);
        w.WriteBits(channelIndex & 7, 3);
        return w.TakeBuffer();
    }

    std::vector<uint8> BuildS2C_ChatCMemJoin(uint8 channelIndex, bool isInitial,
        std::vector<std::pair<uint32, uint32>> const& handleAndPresence)
    {
        BitWriter w(64);
        WriteFrameHeader(w, CH_CHAT, CHAT_CMEM);
        w.WriteBool(isInitial);
        uint32 n = static_cast<uint32>(handleAndPresence.size());
        if (n == 0)
            return {};

        if (n > 64)
            n = 64;

        w.WriteBits(n - 1, 6);
        for (uint32 i = 0; i < n; ++i)
        {
            w.WriteBits(BNET_CHAT_MEMBER_OP_JOIN, 2);
            w.WriteU32(handleAndPresence[i].first);
            w.WriteU32(handleAndPresence[i].second);
            w.WriteBits(0, 3); // statusCount = 0
        }

        w.WriteBits(channelIndex & 7, 3);
        return w.TakeBuffer();
    }

    std::vector<uint8> BuildS2C_ChatCMemLeave(uint8 channelIndex, uint32 memberHandle, uint16 reason)
    {
        BitWriter w(32);
        WriteFrameHeader(w, CH_CHAT, CHAT_CMEM);
        w.WriteBool(false);
        w.WriteBits(0, 6); // 1 change
        w.WriteBits(BNET_CHAT_MEMBER_OP_LEAVE, 2);
        w.WriteU32(memberHandle);
        w.WriteU16(reason);
        w.WriteBits(channelIndex & 7, 3);
        return w.TakeBuffer();
    }

    std::vector<uint8> BuildS2C_ChatCMsg(uint32 senderMemberHandle, std::string const& message, uint8 channelIndex)
    {
        BitWriter w(128);
        WriteFrameHeader(w, CH_CHAT, CHAT_CMSG);
        w.WriteU32(senderMemberHandle);
        w.WriteString(message, 10, 0, 1020);
        w.WriteBits(channelIndex & 7, 3);
        return w.TakeBuffer();
    }

    std::vector<uint8> BuildS2C_CachSvRs(uint32 token, uint16 errorCode)
    {
        BitWriter w(16);
        WriteFrameHeader(w, CH_CACH, CACH_SVRS);
        w.WriteU32(token);
        w.WriteU16(errorCode);
        w.WriteBool(false); // hasAddress = false
        w.WriteBool(false); // hasHost = false
        return w.TakeBuffer();
    }

    std::vector<uint8> BuildS2C_CachCnRs(uint32 token, uint16 errorCode, std::array<uint8, 40> const& handle)
    {
        BitWriter w(64);
        WriteFrameHeader(w, CH_CACH, CACH_CNRS);
        w.WriteU32(token);
        w.WriteU16(errorCode);
        w.WriteBytes(handle.data(), handle.size());
        w.WriteU64(0);     // totalBytes = 0
        w.WriteBool(true); // isFinal = true
        w.WriteBits(0, 11);
        w.AlignByte();
        return w.TakeBuffer();
    }

    std::vector<uint8> BuildS2C_CachNews(uint32 token, uint16 errorCode)
    {
        BitWriter w(16);
        WriteFrameHeader(w, CH_CACH, CACH_NEWS);
        w.WriteU32(token);
        w.WriteU16(errorCode);
        w.WriteBits(0, 6); // count = 0
        return w.TakeBuffer();
    }
}
