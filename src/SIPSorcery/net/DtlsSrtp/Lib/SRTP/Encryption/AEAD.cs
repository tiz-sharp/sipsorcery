// SharpSRTP
// Copyright (C) 2025 Lukas Volf
// 
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
// 
// The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software.
// 
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE 
// SOFTWARE.

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;
using System;
using System.Buffers.Binary;
#if NET8_0_OR_GREATER
using System.Security.Cryptography;
using ReadOnlyBytes = System.ReadOnlySpan<byte>;
using Bytes = System.Span<byte>;
#else
using ReadOnlyBytes = System.ArraySegment<byte>;
using Bytes = System.ArraySegment<byte>;
#endif

namespace SIPSorcery.Net.SharpSRTP.SRTP.Encryption
{
    internal static class AEAD
    {
        public const int BLOCK_SIZE = 12;

        public static void Encrypt(IAeadBlockCipher engine, bool encrypt, ReadOnlyBytes input, Bytes output, byte[] iv, byte[] K_e, int N_tag, ReadOnlyBytes associatedData)
        {
            Encrypt(engine, encrypt, input, output, iv, new KeyParameter(K_e), N_tag, associatedData);
        }

        public static void Encrypt(IAeadBlockCipher engine, bool encrypt, ReadOnlyBytes input, Bytes output, byte[] iv, KeyParameter K_e, int N_tag, ReadOnlyBytes associatedData)
        {
            var parameters = new AeadParameters(K_e, N_tag << 3, iv);
            engine.Init(encrypt, parameters);

            engine.ProcessAadBytes(associatedData);

            int len = engine.ProcessBytes(input, output);

            // throws when the MAC fails to match
            engine.DoFinal(output.Slice(len));
        }

        /// <summary>Whether a decryption threw <paramref name="exception"/> because the packet isn't authentic.</summary>
        public static bool IsAuthenticationFailure(Exception exception)
        {
#if NET8_0_OR_GREATER
            if (exception is AuthenticationTagMismatchException)
            {
                return true;
            }
#endif
            return exception is InvalidCipherTextException;
        }

        public static void GenerateMessageKeyIV(ReadOnlySpan<byte> k_s, uint ssrc, ulong index, Span<byte> iv)
        {
            k_s.Slice(0, BLOCK_SIZE).CopyTo(iv);

            // XOR ssrc at offset 2 (3 bytes for 48-bit index)
            var ssrcSpan = iv.Slice(2, 4);
            BinaryPrimitives.WriteUInt32BigEndian(ssrcSpan,
                BinaryPrimitives.ReadUInt32BigEndian(ssrcSpan) ^ ssrc);

            // XOR index at offset 6 (6 bytes for 48-bit index)
            var indexSpan = iv.Slice(4, 8);
            BinaryPrimitives.WriteUInt64BigEndian(indexSpan,
                BinaryPrimitives.ReadUInt64BigEndian(indexSpan) ^ (index & 0x0000_FFFF_FFFF_FFFF));
        }
    }

#if NET8_0_OR_GREATER
    /// <summary>
    /// AES-GCM on the platform's library, which keeps the expanded key between packets and allocates nothing for
    /// them. Its native handle is released by its finaliser, see <see cref="Authentication.HMAC.Create"/>.
    /// </summary>
    internal sealed class AesGcmEngine
    {
        private readonly AesGcm _gcm;
        private readonly int _tagSize;
        private readonly byte[] _lastIv = new byte[AEAD.BLOCK_SIZE];
        private bool _hasLastIv;

        public AesGcmEngine(byte[] key, int tagSize)
        {
            _gcm = new AesGcm(key, tagSize);
            _tagSize = tagSize;
        }

        /// <summary>Encrypts or decrypts in place or between buffers; the tag follows the ciphertext.</summary>
        public void Encrypt(bool encrypt, ReadOnlySpan<byte> input, Span<byte> output, ReadOnlySpan<byte> iv, ReadOnlySpan<byte> associatedData)
        {
            if (encrypt)
            {
                // the same check as GcmBlockCipher: a reused nonce gives the authentication key away
                if (_hasLastIv && iv.SequenceEqual(_lastIv))
                {
                    throw new ArgumentException("cannot reuse nonce for GCM encryption");
                }
                iv.CopyTo(_lastIv);
                _hasLastIv = true;

                _gcm.Encrypt(iv, input, output.Slice(0, input.Length), output.Slice(input.Length, _tagSize), associatedData);
            }
            else
            {
                var length = input.Length - _tagSize;
                if (length < 0)
                {
                    throw new InvalidCipherTextException("data too short");
                }

                _gcm.Decrypt(iv, input.Slice(0, length), input.Slice(length), output.Slice(0, length), associatedData);
            }
        }
    }
#endif
}
