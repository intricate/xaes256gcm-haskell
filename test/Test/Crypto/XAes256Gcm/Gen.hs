module Test.Crypto.XAes256Gcm.Gen
  ( genSymmetricKey
  , genNonce
  ) where

import Crypto.XAes256Gcm.Key ( SymmetricKey, mkSymmetricKey )
import Crypto.XAes256Gcm.Nonce ( Nonce, mkNonce )
import Hedgehog ( Gen )
import qualified Hedgehog.Range as Range
import Prelude
import Test.Gen ( genByteArray )

genSymmetricKey :: Gen SymmetricKey
genSymmetricKey = do
  bs <- genByteArray (Range.singleton 32)
  case mkSymmetricKey bs of
    Nothing -> fail "failed to generate a SymmetricKey"
    Just x -> pure x

genNonce :: Gen Nonce
genNonce = do
  bs <- genByteArray (Range.singleton 24)
  case mkNonce bs of
    Nothing -> fail "failed to generate a Nonce"
    Just x -> pure x
