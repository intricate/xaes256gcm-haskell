{-# LANGUAGE PatternSynonyms #-}

module Crypto.XAes256Gcm.Nonce
  ( Nonce (Nonce)
  , mkNonce
  , generateNonce
  ) where

import qualified Crypto.Random as Crypto
import qualified Data.ByteArray as BA
import Data.ByteString ( ByteString )
import Prelude

-- | 192-bit nonce.
newtype Nonce = MkNonce ByteString
  deriving newtype (Show, Eq)

pattern Nonce :: ByteString -> Nonce
pattern Nonce bs <- MkNonce bs

{-# COMPLETE Nonce #-}

-- | Construct a 'Nonce'.
--
-- If the provided byte string does not have a length of @24@, 'Nothing' is
-- returned.
mkNonce :: ByteString -> Maybe Nonce
mkNonce bs
  | BA.length bs == 24 = Just (MkNonce bs)
  | otherwise = Nothing

-- | Generate a random 'Nonce'.
generateNonce :: IO Nonce
generateNonce = do
  bs <- Crypto.getRandomBytes 24 :: IO ByteString
  case mkNonce bs of
    Just x -> pure x
    Nothing -> error "generateNonce: impossible: failed to randomly generate 24 bytes"
