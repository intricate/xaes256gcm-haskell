{-# LANGUAGE PatternSynonyms #-}

-- | Implementation of [KC-XAES-256](https://eprint.iacr.org/2025/758.pdf), a
-- key-committing variant of [XAES-256-GCM](https://c2sp.org/XAES-256-GCM)
-- which retains FIPS 140 compliance.
module Crypto.KcXAes256
  ( -- * Key commitment
    KeyCommitment (KeyCommitment)
  , mkKeyCommitment
  , keyCommitmentToBytes
    -- * Encryption and decryption
  , KcXAes256
  , initialize
  , appendAdditionalData
  , encrypt
  , decrypt
  , finalize
  , simpleEncrypt
  , simpleDecrypt
  ) where

import qualified Crypto.Cipher.Types as Crypto
import qualified Crypto.Error as Crypto
import qualified Crypto.XAes256Gcm as XAes
import qualified Crypto.XAes256Gcm.Internal as XAes
import qualified Crypto.XAes256Gcm.Key as XAes
import qualified Crypto.XAes256Gcm.Nonce as XAes
import Data.Bifunctor ( second )
import Data.ByteArray ( ByteArray, ByteArrayAccess, ScrubbedBytes )
import qualified Data.ByteArray as BA
import Prelude

-- | 256-bit key commitment.
newtype KeyCommitment = MkKeyCommitment ScrubbedBytes
  deriving newtype (Show)

-- | Performs a constant-time equality check.
instance Eq KeyCommitment where
  KeyCommitment x == KeyCommitment y = x `BA.constEq` y

pattern KeyCommitment :: ScrubbedBytes -> KeyCommitment
pattern KeyCommitment bs <- MkKeyCommitment bs

{-# COMPLETE KeyCommitment #-}

-- | Construct a key commitment.
--
-- If the provided byte string does not have a length of @32@, 'Nothing' is
-- returned.
mkKeyCommitment :: ScrubbedBytes -> Maybe KeyCommitment
mkKeyCommitment bs
  | BA.length bs == 32 = Just (MkKeyCommitment bs)
  | otherwise = Nothing

-- | Get the raw bytes associated with a key commitment.
keyCommitmentToBytes :: KeyCommitment -> ScrubbedBytes
keyCommitmentToBytes (KeyCommitment bs) = bs

-- | Derive a key commitment as described in the
-- [@KC-XAES-Encrypt@ specification](https://eprint.iacr.org/2025/758.pdf).
deriveKeyCommitment :: XAes.SymmetricKey -> XAes.Nonce -> Crypto.CryptoFailable KeyCommitment
deriveKeyCommitment (XAes.SymmetricKey k) (XAes.Nonce n) = do
  cipher <- Crypto.cipherInit k

      -- X1 = AES256ₖ(const3 ∥ U)
  let x1 :: ScrubbedBytes
      x1 = Crypto.ecbEncrypt cipher (const3 <> u)

      k1 :: ScrubbedBytes
      k1 = XAes.mkK1 cipher

      -- W1 = X1 ⊕ (V ∥ const4) ⊕ K1
      w1 :: ScrubbedBytes
      w1 =
        (x1 `BA.xor` (v <> const4) :: ScrubbedBytes)
          `BA.xor` k1

      -- W2 = X1 ⊕ (V ∥ const5) ⊕ K1
      w2 :: ScrubbedBytes
      w2 =
        (x1 `BA.xor` (v <> const5) :: ScrubbedBytes)
          `BA.xor` k1

      -- KC = AES256ₖ(W1) ∥ AES256ₖ(W2)
      kc :: ScrubbedBytes
      kc = Crypto.ecbEncrypt cipher w1 <> Crypto.ecbEncrypt cipher w2

  pure (MkKeyCommitment kc)
  where
    u :: ScrubbedBytes
    v :: ScrubbedBytes
    (u, v) = BA.splitAt 12 (BA.convert n)

    const3 :: ScrubbedBytes
    const3 = "XCMT"

    const4 :: ScrubbedBytes
    const4 = BA.pack [0x00, 0x01, 0x00, 0x01]

    const5 :: ScrubbedBytes
    const5 = BA.pack [0x00, 0x01, 0x00, 0x02]

-- | KC-XAES-256 AEAD context.
newtype KcXAes256 = KcXAes256 XAes.XAes256Gcm

-- | Initialize a KC-XAES-256 context and derive a key commitment.
initialize ::
  XAes.SymmetricKey ->
  XAes.Nonce ->
  Crypto.CryptoFailable (KcXAes256, KeyCommitment)
initialize k n = do
  xaes256gcm <- XAes.initialize k n
  kc <- deriveKeyCommitment k n
  pure (KcXAes256 xaes256gcm, kc)

-- | Append additional data to be authenticated in the KC-XAES-256 context.
appendAdditionalData :: ByteArrayAccess aad => KcXAes256 -> aad -> KcXAes256
appendAdditionalData (KcXAes256 aead) aad =
  KcXAes256 (XAes.appendAdditionalData aead aad)

-- | Encrypt bytes using KC-XAES-256 and return the updated context.
encrypt :: ByteArray ba => KcXAes256 -> ba -> (ba, KcXAes256)
encrypt (KcXAes256 aead) m = second KcXAes256 (XAes.encrypt aead m)

-- | Decrypt bytes using KC-XAES-256 and return the updated context.
decrypt :: ByteArray ba => KcXAes256 -> ba -> (ba, KcXAes256)
decrypt (KcXAes256 aead) c = second KcXAes256 (XAes.decrypt aead c)

-- | Finalize the KC-XAES-256 context and compute an authentication tag.
finalize ::
  KcXAes256 ->
  -- | Desired authentication tag length (in bytes).
  Int ->
  Crypto.AuthTag
finalize (KcXAes256 aead) = XAes.finalize aead

-- | Simple KC-XAES-256 encryption.
simpleEncrypt ::
  (ByteArrayAccess aad, ByteArray ba) =>
  -- | Symmetric key.
  XAes.SymmetricKey ->
  -- | Nonce.
  XAes.Nonce ->
  -- | Plaintext.
  ba ->
  -- | Additional authenticated data.
  Maybe aad ->
  -- | Desired authentication tag length (in bytes).
  Int ->
  Crypto.CryptoFailable (ba, Crypto.AuthTag, KeyCommitment)
simpleEncrypt k n m mbAad tLen = do
  (st1, kc) <- initialize k n
  let st2 =
        case mbAad of
          Nothing -> st1
          Just aad -> appendAdditionalData st1 aad
      (c, st3) = encrypt st2 m
      t = finalize st3 tLen
  pure (c, t, kc)

-- | Simple KC-XAES-256 decryption.
simpleDecrypt ::
  (ByteArrayAccess aad, ByteArray ba) =>
  -- | Symmetric key.
  XAes.SymmetricKey ->
  -- | Nonce.
  XAes.Nonce ->
  -- | Ciphertext.
  ba ->
  -- | Expected additional authenticated data.
  Maybe aad ->
  -- | Expected key commitment.
  KeyCommitment ->
  -- | Expected authentication tag.
  Crypto.AuthTag ->
  Crypto.CryptoFailable (Maybe ba)
simpleDecrypt k n c mbAad expectedKc expectedT = do
  (st1, actualKc) <- initialize k n
  case expectedKc == actualKc of
    False -> pure Nothing
    True -> do
      let st2 =
            case mbAad of
              Nothing -> st1
              Just aad -> appendAdditionalData st1 aad
          (m, st3) = decrypt st2 c
          actualT = finalize st3 (BA.length expectedT)
      if expectedT == actualT
        then pure (Just m)
        else pure Nothing
