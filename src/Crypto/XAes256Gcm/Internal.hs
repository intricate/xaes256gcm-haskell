module Crypto.XAes256Gcm.Internal
  ( DerivedSymmetricKey (..)
  , DerivedNonce (..)
  , deriveKeyAndNonce
  , mkK1
  ) where

import qualified Crypto.Cipher.AES as Crypto
import qualified Crypto.Cipher.Types as Crypto
import qualified Crypto.Error as Crypto
import qualified Crypto.Random as Crypto
import Crypto.XAes256Gcm.Key ( SymmetricKey (..) )
import Crypto.XAes256Gcm.Nonce ( Nonce (..) )
import Data.Bifunctor ( second )
import Data.Bits ( shiftL, shiftR, (.&.), (.|.) )
import Data.ByteArray ( ByteArray, ByteArrayAccess, ScrubbedBytes )
import qualified Data.ByteArray as BA
import Data.ByteString ( ByteString )
import Prelude

mkK1 :: Crypto.AES256 -> ScrubbedBytes
mkK1 cipher =
  -- L = AES-256ₖ(0x00, ..., 0x00)
  let l :: ScrubbedBytes
      l = Crypto.ecbEncrypt cipher $ BA.zero (Crypto.blockSize cipher)

      lShifted :: ScrubbedBytes
      lShifted = shiftLeftOneByteArray l
  in
    case BA.uncons l of
      Nothing -> error "deriveKeyAndNonce: impossible: l is an empty byte array"
      Just (b, _)
        | b .&. 0x80 == 0 ->
            -- MSB is clear.
            --
            -- K1 = L << 1
            lShifted
        | otherwise ->
            -- MSB is set.
            --
            -- K1 = (L << 1) ⊕ (0x00, ..., 0x00, 0b10000111)
            lShifted `BA.xor` ((BA.zero (Crypto.blockSize cipher - 1) :: ByteString) `BA.snoc` 0x87)
  where
    shiftLeftOneByteArray :: ByteArray ba => ba -> ba
    shiftLeftOneByteArray ba = BA.pack $ go 0 [] (reverse $ BA.unpack ba)
      where
        go _ acc [] = acc
        go lastMsb acc (b : bs) =
          let thisMsb = (b .&. 0x80) `shiftR` 7
              shiftedB = (b `shiftL` 1) .|. lastMsb
          in go thisMsb (shiftedB : acc) bs

-- | 256-bit derived symmetric key.
newtype DerivedSymmetricKey = DerivedSymmetricKey ScrubbedBytes

-- | 96-bit derived nonce.
newtype DerivedNonce = DerivedNonce ByteString

-- | XAES-256-GCM
-- [key derivation algorithm](https://github.com/C2SP/C2SP/blob/36b7b706894bbeaa8984b2a86b4143f65f1ff913/XAES-256-GCM.md#detailed-key-derivation-algorithm)
deriveKeyAndNonce :: SymmetricKey -> Nonce -> Crypto.CryptoFailable (DerivedSymmetricKey, DerivedNonce)
deriveKeyAndNonce (SymmetricKey k) (Nonce n) = do
  cipher <- Crypto.cipherInit k

  let k1 = mkK1 cipher

      -- Kₓ = AES-256ₖ(M1 ⊕ K1) || AES-256ₖ(M2 ⊕ K1)
      kx =
        Crypto.ecbEncrypt cipher (m1 `BA.xor` k1)
          <> Crypto.ecbEncrypt cipher (m2 `BA.xor` k1)

      -- Nₓ = N[12:]
      nx = BA.drop 12 n

  pure (DerivedSymmetricKey kx, DerivedNonce nx)
  where
    -- M1 = 0x00 || 0x01 || 0x58 || 0x00 || N[:12]
    m1 :: ByteString
    m1 = BA.pack [0x00, 0x01, 0x58, 0x00] <> BA.take 12 n

    -- M2 = 0x00 || 0x02 || 0x58 || 0x00 || N[:12]
    m2 :: ByteString
    m2 = BA.pack [0x00, 0x02, 0x58, 0x00] <> BA.take 12 n
