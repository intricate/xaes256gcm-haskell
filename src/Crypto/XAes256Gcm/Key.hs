{-# LANGUAGE PatternSynonyms #-}

module Crypto.XAes256Gcm.Key
  ( SymmetricKey (SymmetricKey)
  , mkSymmetricKey
  , generateSymmetricKey
  ) where

import qualified Crypto.Random as Crypto
import Data.ByteArray ( ScrubbedBytes )
import qualified Data.ByteArray as BA
import Prelude

-- | 256-bit symmetric key.
newtype SymmetricKey = MkSymmetricKey ScrubbedBytes
  deriving newtype (Show, Eq)

pattern SymmetricKey :: ScrubbedBytes -> SymmetricKey
pattern SymmetricKey bs <- MkSymmetricKey bs

{-# COMPLETE SymmetricKey #-}

-- | Construct a 'SymmetricKey'.
--
-- If the provided byte string does not have a length of @32@, 'Nothing' is
-- returned.
mkSymmetricKey :: ScrubbedBytes -> Maybe SymmetricKey
mkSymmetricKey bs
  | BA.length bs == 32 = Just (MkSymmetricKey bs)
  | otherwise = Nothing

-- | Generate a random 'SymmetricKey'.
generateSymmetricKey :: IO SymmetricKey
generateSymmetricKey = do
  bs <- Crypto.getRandomBytes 32 :: IO ScrubbedBytes
  case mkSymmetricKey bs of
    Just x -> pure x
    Nothing -> error "generateSymmetricKey: impossible: failed to randomly generate 32 bytes"
