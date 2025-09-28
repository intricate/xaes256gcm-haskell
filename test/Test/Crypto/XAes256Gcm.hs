{-# LANGUAGE TemplateHaskell #-}

module Test.Crypto.XAes256Gcm
  ( tests
  ) where

import qualified Crypto.Error as Crypto
import Crypto.XAes256Gcm
  ( appendAdditionalData
  , encrypt
  , finalize
  , initialize
  , simpleDecrypt
  , simpleEncrypt
  )
import Crypto.XAes256Gcm.Key ( mkSymmetricKey )
import Crypto.XAes256Gcm.Nonce ( mkNonce )
import qualified Data.Base16.Types as B16
import qualified Data.ByteArray as BA
import Data.ByteString ( ByteString )
import qualified Data.ByteString.Base16 as B16
import qualified Data.Text as T
import Hedgehog
  ( Property
  , checkParallel
  , discover
  , forAll
  , property
  , tripping
  , withTests
  , (===)
  )
import qualified Hedgehog.Gen as Gen
import qualified Hedgehog.Range as Range
import Prelude
import Test.Crypto.XAes256Gcm.Gen ( genNonce, genSymmetricKey )

tests :: IO Bool
tests = checkParallel $$(discover)

prop_roundTrip_encryptDecrypt :: Property
prop_roundTrip_encryptDecrypt = property $ do
  k <- forAll genSymmetricKey
  n <- forAll genNonce
  p <- forAll $ Gen.bytes (Range.linear 0 2048)
  aad <- forAll $ Gen.maybe $ Gen.bytes (Range.linear 0 2048)
  tagLen <- forAll $ Gen.int (Range.linear 0 16)
  xaes256gcm <-
    case initialize k n of
      Crypto.CryptoFailed err -> fail $ "Failed to initialize XAES-256-GCM context: " <> show err
      Crypto.CryptoPassed x -> pure x
  tripping
    p
    (\m -> simpleEncrypt xaes256gcm m aad tagLen)
    (\(c, tag) -> simpleDecrypt xaes256gcm c aad tag)

-- | First
-- [test vector](https://github.com/C2SP/C2SP/blob/36b7b706894bbeaa8984b2a86b4143f65f1ff913/XAES-256-GCM.md#test-vectors).
prop_testVector1 :: Property
prop_testVector1 = withTests 1 . property $ do
  k <-
    case B16.decodeBase16Untyped "0101010101010101010101010101010101010101010101010101010101010101" of
      Left err -> fail $ "Failed to decode key: " <> T.unpack err
      Right kBs ->
        case mkSymmetricKey (BA.convert kBs) of
          Nothing -> fail "Failed to construct key"
          Just k -> pure k
  n <-
    case mkNonce "ABCDEFGHIJKLMNOPQRSTUVWX" of
      Nothing -> fail "Failed to construct nonce"
      Just n -> pure n
  st <-
    case initialize k n of
      Crypto.CryptoFailed err -> fail $ "Failed to initialize XAES-256-GCM context: " <> show err
      Crypto.CryptoPassed x -> pure x
  let plaintext = "XAES-256-GCM"
      expectedCiphertext = B16.assertBase16 "ce546ef63c9cc60765923609b33a9a1974e96e52daf2fcf7075e2271"
      (actualCiphertext, nextSt) = encrypt st plaintext
      t = finalize nextSt 16
  expectedCiphertext === B16.encodeBase16' (actualCiphertext <> BA.convert t)

-- | Second
-- [test vector](https://github.com/C2SP/C2SP/blob/36b7b706894bbeaa8984b2a86b4143f65f1ff913/XAES-256-GCM.md#test-vectors).
prop_testVector2 :: Property
prop_testVector2 = withTests 1 . property $ do
  k <-
    case B16.decodeBase16Untyped "0303030303030303030303030303030303030303030303030303030303030303" of
      Left err -> fail $ "Failed to decode key: " <> T.unpack err
      Right kBs ->
        case mkSymmetricKey (BA.convert kBs) of
          Nothing -> fail "Failed to construct key"
          Just k -> pure k
  n <-
    case mkNonce "ABCDEFGHIJKLMNOPQRSTUVWX" of
      Nothing -> fail "Failed to construct nonce"
      Just n -> pure n
  st1 <-
    case initialize k n of
      Crypto.CryptoFailed err -> fail $ "Failed to initialize XAES-256-GCM context: " <> show err
      Crypto.CryptoPassed x -> pure x
  let plaintext = "XAES-256-GCM"
      aad = "c2sp.org/XAES-256-GCM" :: ByteString
      expectedCiphertext = B16.assertBase16 "986ec1832593df5443a179437fd083bf3fdb41abd740a21f71eb769d"
      st2 = appendAdditionalData st1 aad
      (actualCiphertext, st3) = encrypt st2 plaintext
      t = finalize st3 16
  expectedCiphertext === B16.encodeBase16' (actualCiphertext <> BA.convert t)
