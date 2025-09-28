module Main where

import Hedgehog.Main ( defaultMain )
import Prelude
import qualified Test.Crypto.XAes256Gcm

main :: IO ()
main =
  defaultMain
    [ Test.Crypto.XAes256Gcm.tests
    ]
