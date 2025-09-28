-- | Implementation of [XAES-256-GCM](https://c2sp.org/XAES-256-GCM), a FIPS
-- 140 compliant AEAD scheme with 256-bit keys and 192-bit nonces.
module Crypto.XAes256Gcm
  ( XAes256Gcm
  , initialize
  , appendAdditionalData
  , encrypt
  , decrypt
  , finalize
  , simpleEncrypt
  , simpleDecrypt
  ) where

import qualified Crypto.Cipher.AES as Crypto
import qualified Crypto.Cipher.Types as Crypto
import qualified Crypto.Error as Crypto
import Crypto.XAes256Gcm.Internal
  ( DerivedNonce (..), DerivedSymmetricKey (..), deriveKeyAndNonce )
import Crypto.XAes256Gcm.Key ( SymmetricKey (..) )
import Crypto.XAes256Gcm.Nonce ( Nonce (..) )
import Data.Bifunctor ( second )
import Data.ByteArray ( ByteArray, ByteArrayAccess )
import qualified Data.ByteArray as BA
import Prelude

-- | XAES-256-GCM AEAD context.
newtype XAes256Gcm = XAes256Gcm (Crypto.AEAD Crypto.AES256)

-- | Initialize an XAES-256-GCM context.
initialize :: SymmetricKey -> Nonce -> Crypto.CryptoFailable XAes256Gcm
initialize k n = do
  (DerivedSymmetricKey kx, DerivedNonce nx) <- deriveKeyAndNonce k n
  cipher <- Crypto.cipherInit kx
  aeadCtx <- Crypto.aeadInit Crypto.AEAD_GCM cipher nx
  pure (XAes256Gcm aeadCtx)

-- | Append additional data to be authenticated in the XAES-256-GCM context.
appendAdditionalData :: ByteArrayAccess aad => XAes256Gcm -> aad -> XAes256Gcm
appendAdditionalData (XAes256Gcm aead) aad =
  XAes256Gcm (Crypto.aeadAppendHeader aead aad)

-- | Encrypt bytes using XAES-256-GCM and return the updated context.
encrypt :: ByteArray ba => XAes256Gcm -> ba -> (ba, XAes256Gcm)
encrypt (XAes256Gcm aead) m = second XAes256Gcm (Crypto.aeadEncrypt aead m)

-- | Decrypt bytes using XAES-256-GCM and return the updated context.
decrypt :: ByteArray ba => XAes256Gcm -> ba -> (ba, XAes256Gcm)
decrypt (XAes256Gcm aead) c = second XAes256Gcm (Crypto.aeadDecrypt aead c)

-- | Finalize the XAES-256-GCM context and compute an authentication tag.
finalize ::
  XAes256Gcm ->
  -- | Desired authentication tag length (in bytes).
  Int ->
  Crypto.AuthTag
finalize (XAes256Gcm aead) = Crypto.aeadFinalize aead

-- | Simple XAES-256-GCM encryption.
simpleEncrypt ::
  (ByteArrayAccess aad, ByteArray ba) =>
  -- | XAES-256-GCM context.
  XAes256Gcm ->
  -- | Plaintext.
  ba ->
  -- | Additional authenticated data.
  Maybe aad ->
  -- | Desired authentication tag length (in bytes).
  Int ->
  (ba, Crypto.AuthTag)
simpleEncrypt st1 m mbAad tLen =
  let st2 =
        case mbAad of
          Nothing -> st1
          Just aad -> appendAdditionalData st1 aad
      (c, st3) = encrypt st2 m
      t = finalize st3 tLen
  in (c, t)

-- | Simple XAES-256-GCM decryption.
simpleDecrypt ::
  (ByteArrayAccess aad, ByteArray ba) =>
  -- | XAES-256-GCM context.
  XAes256Gcm ->
  -- | Ciphertext.
  ba ->
  -- | Additional authenticated data.
  Maybe aad ->
  -- | Authentication tag.
  Crypto.AuthTag ->
  Maybe ba
simpleDecrypt st1 c mbAad expectedT =
  let st2 =
        case mbAad of
          Nothing -> st1
          Just aad -> appendAdditionalData st1 aad
      (m, st3) = decrypt st2 c
      actualT = finalize st3 (BA.length expectedT)
  in
    if expectedT == actualT
      then Just m
      else Nothing
