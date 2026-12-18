local rsa = require("crypto.rsa")
local bignum = require("crypto.bignum")
local utils = require("crypto.utils")
local bytes = utils.bytes
local string_rep = string.rep
local sha256 = require("crypto.sha256")
local sha512 = require("crypto.sha512")

--- A 1024-bit key, its SubjectPublicKeyInfo and a PKCS #1 v1.5 ciphertext of
--- MESSAGE, all from OpenSSL 4.1.0:
---   openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:1024 -out k.pem
---   openssl rsa -in k.pem -traditional -outform DER     (PRIVATE_DER)
---   openssl pkey -in k.pem -pubout -outform DER         (PUBLIC_DER)
---   openssl pkeyutl -encrypt -pubin -inkey pub.der -keyform DER
---     -pkeyopt rsa_padding_mode:pkcs1 -in msg           (CIPHERTEXT)
local PRIVATE_DER = bytes.from_hex(
  "3082025d02010002818100c6e5cedaaea97b79f3432bc39d7e2da935f3d0b171a8e892e685d8fcf7b07fafa85b873b16"
    .. "7c5beb5cfb2d1c292e664b44346e3f4474a729c87d2a6d86bafab8471f8a04d922fdb38513e640bf1f57c33cfb011421"
    .. "16a327a5763006a691a85567e10471de532fa2472b97183f25c8970da73ce76d9bd41d5fc15f5c8bc112b50203010001"
    .. "02818100888bbc36e531f553036e59dd31822e56bc7366126bb549f58fccd3ead7209488434c92ca3de5a23532e03d57"
    .. "d7edc2cc6946956959d5bbed3376ba69f6d4e6c9e4b3acecd0f0c91a95117779ac5bef0090d1f6080526a90f2ede7d28"
    .. "591c158892f1820f98d339b33bf84b0114a1142314e2701bf3abc33422bbf71340d8bd01024100f90d18535c60c58fdc"
    .. "27eb99c6fb1fafb348dd67f45f0403a65253199712dd022508bba9fff8289708e7ea6fad4db642874ae4c347685ed716"
    .. "626a0f76e154f3024100cc727af9f74f5cdaa84e97e73879467af561421d16f77322c49d9a9c74b46c6fcc87529b49f2"
    .. "68f6e8ce035d5fc2b7ff14596714a6b40e66d835a978763783b70241008bf2d2d78d128811d5f9ccc7a5ebd99b66d8ac"
    .. "29cd45534125c61f1243358361c023cf28b140e6b63077f9e1f575b4d45fa8333294bece8478fca672b82fd90702406b"
    .. "7db14ca58bb37d3f4a7b31558ee5d0961cf99ec3c97c5e86537acbd1cc5ecaf5151d088a7b8a566f1689cc5921ce8dad"
    .. "8c47d722c2be63b23f9c87ba57fbc702403d45af5077f4264dbcc3f32d5e10e84ecb02208faf7533e550a7f92179f3ec"
    .. "fa4920be31925410a48b769cfc9558280507f8b50da58dcc56e7be0606248ecc40"
)
local PUBLIC_DER = bytes.from_hex(
  "30819f300d06092a864886f70d010101050003818d0030818902818100c6e5cedaaea97b79f3432bc39d7e2da935f3d0"
    .. "b171a8e892e685d8fcf7b07fafa85b873b167c5beb5cfb2d1c292e664b44346e3f4474a729c87d2a6d86bafab8471f8a"
    .. "04d922fdb38513e640bf1f57c33cfb01142116a327a5763006a691a85567e10471de532fa2472b97183f25c8970da73c"
    .. "e76d9bd41d5fc15f5c8bc112b50203010001"
)
local CIPHERTEXT = bytes.from_hex(
  "ba95f036a76655b36813453924193f630a0a43597a4cffef5214b509ef2ba7f2cbae3bec93dc15c1e1321f0a493655c5"
    .. "4d955033bcf3f7ada7c72d1c3ee042a3917141e1db8b316d88278efb50b2739cef85549cea472f1f98bfbf707151c6e2"
    .. "04ccc50d1664159b5a527e1e15499a07439f20a728731ba49e66db831b9d9b3c"
)
--- Keys from `openssl genrsa` (OpenSSL 4.1.1) in each encoding, for sizes whose modulus does and does not
--- start with a byte of 0x80 or more (so with and without a leading zero in its INTEGER):
---   openssl rsa -traditional -outform DER                 (pkcs1)
---   openssl pkcs8 -topk8 -nocrypt -outform DER            (pkcs8)
---   openssl rsa -pubout -outform DER                      (spki)
---   openssl rsa -RSAPublicKey_out -outform DER            (rsa_public)
local VECTORS = {
  {
    bits = 512,
    pkcs1 = bytes.from_hex(
      "3082013b020100024100e28a1cdfff6a6c833c6969b88a4d0cf811bb0772bb4803013cce098e944b399d5f2827a45062"
        .. "42f16f539039c0e8b27fb8347d343a5a3991f6f171db93213f0b020301000102403d32622a80ad17333c969d60a4bbbb"
        .. "cd27bd067e0fe99c26316ed75614e95d5e8ba20defad720a7efb1aa7edd0ad309a96c956eb9dffa3e8fc143348ef5ad5"
        .. "c1022100fb8fc0573ffc30a468e287d2e5f21fad4d3d383fd57f29c5af3f153d3745f19f022100e68957a8bfdc4c204a"
        .. "ab4aadfd647379d0d2bf63602e707f5a5ca6ed36e67315022100c632fd5500e9be9d5ab1d857b6aa2c810b5107a76b9b"
        .. "b41ab7b759119121ff7b022100a1dab34caac7443b37b163511ca235e0c497f1ff173c0387a62d7e94f5027eb102203b"
        .. "8ab47508f5b784f7b0adb561036717d43380dcab87edb5c937ea5f0b622f75"
    ),
    pkcs8 = bytes.from_hex(
      "30820155020100300d06092a864886f70d01010105000482013f3082013b020100024100e28a1cdfff6a6c833c6969b8"
        .. "8a4d0cf811bb0772bb4803013cce098e944b399d5f2827a4506242f16f539039c0e8b27fb8347d343a5a3991f6f171db"
        .. "93213f0b020301000102403d32622a80ad17333c969d60a4bbbbcd27bd067e0fe99c26316ed75614e95d5e8ba20defad"
        .. "720a7efb1aa7edd0ad309a96c956eb9dffa3e8fc143348ef5ad5c1022100fb8fc0573ffc30a468e287d2e5f21fad4d3d"
        .. "383fd57f29c5af3f153d3745f19f022100e68957a8bfdc4c204aab4aadfd647379d0d2bf63602e707f5a5ca6ed36e673"
        .. "15022100c632fd5500e9be9d5ab1d857b6aa2c810b5107a76b9bb41ab7b759119121ff7b022100a1dab34caac7443b37"
        .. "b163511ca235e0c497f1ff173c0387a62d7e94f5027eb102203b8ab47508f5b784f7b0adb561036717d43380dcab87ed"
        .. "b5c937ea5f0b622f75"
    ),
    spki = bytes.from_hex(
      "305c300d06092a864886f70d0101010500034b003048024100e28a1cdfff6a6c833c6969b88a4d0cf811bb0772bb4803"
        .. "013cce098e944b399d5f2827a4506242f16f539039c0e8b27fb8347d343a5a3991f6f171db93213f0b0203010001"
    ),
    rsa_public = bytes.from_hex(
      "3048024100e28a1cdfff6a6c833c6969b88a4d0cf811bb0772bb4803013cce098e944b399d5f2827a4506242f16f5390"
        .. "39c0e8b27fb8347d343a5a3991f6f171db93213f0b0203010001"
    ),
  },
  {
    bits = 1017,
    pkcs1 = bytes.from_hex(
      "3082025802010002818001a602e2b9a53fab7648ffe0e3a13565e0e27117495a18447e376dcef72be42f9e607395fa2b"
        .. "b4f55a3f0d668243dbbc489abd7bb9d2db5c4af95ad6b3261286aeef244294cb8e4a37a25227ca9cc5b547f11d380903"
        .. "0aa0415555b64500c94d10b9f88a79868c4564d9c376ec03d68a8d290dd8119c77f7d0be124cfe389d25020301000102"
        .. "818000f58af0487c31d39dfb5386926b961a35030c323467cb7eeec1698ee69a0f26f5cbc0f51e9e97a7ba5ebd794b8a"
        .. "182c314277c5a9955a35151a89142b2097ded3c7c09707cada99b46846e8a576156f49338eda458d5436d0e8e44541d7"
        .. "b9e3e1cec2ae410957c375f3c347f916c80d610ce5e3a529e2351368a58c5950707102401eacf3b4a48cce9ca12ccc01"
        .. "9f902b806ddd99ed8e8666506c7c34788eb7da283c97e513c8e1c607c519b44ad9ecafeab61621a8f862bf53e9af4c20"
        .. "583743db02400dc1d9fc2c0278dc2facd9185cd860eae0c5495ab8f3c134b386324e4b2f27f160d4ade5090ccd3e868a"
        .. "19e38229306ccf59fc51d3c54261c006f401f545f2ff02400a225324e393cd123bc103e8a96144adda1df2a363898d35"
        .. "969175f83a160d116beb3677d1ce9cd0a651f6991fe3acbe5ac776f94e8db8edacef07b44bd07e2f02400db441755651"
        .. "d01b66d2842024bcd72ea26164c51ee09261f14388f13d2be85a26df35aaa5ed3eb73e466bab9a897557aee630d74261"
        .. "89d2ddfb0f2eb429cdf902400d618bff1067f65b434733eccea076b09ceb2c5cfe346bf552816343fd1b6d7c241e1452"
        .. "780180edea1d6cb997be4f366768c04e4b3fe576899fceafa8944553"
    ),
    pkcs8 = bytes.from_hex(
      "30820272020100300d06092a864886f70d01010105000482025c3082025802010002818001a602e2b9a53fab7648ffe0"
        .. "e3a13565e0e27117495a18447e376dcef72be42f9e607395fa2bb4f55a3f0d668243dbbc489abd7bb9d2db5c4af95ad6"
        .. "b3261286aeef244294cb8e4a37a25227ca9cc5b547f11d3809030aa0415555b64500c94d10b9f88a79868c4564d9c376"
        .. "ec03d68a8d290dd8119c77f7d0be124cfe389d25020301000102818000f58af0487c31d39dfb5386926b961a35030c32"
        .. "3467cb7eeec1698ee69a0f26f5cbc0f51e9e97a7ba5ebd794b8a182c314277c5a9955a35151a89142b2097ded3c7c097"
        .. "07cada99b46846e8a576156f49338eda458d5436d0e8e44541d7b9e3e1cec2ae410957c375f3c347f916c80d610ce5e3"
        .. "a529e2351368a58c5950707102401eacf3b4a48cce9ca12ccc019f902b806ddd99ed8e8666506c7c34788eb7da283c97"
        .. "e513c8e1c607c519b44ad9ecafeab61621a8f862bf53e9af4c20583743db02400dc1d9fc2c0278dc2facd9185cd860ea"
        .. "e0c5495ab8f3c134b386324e4b2f27f160d4ade5090ccd3e868a19e38229306ccf59fc51d3c54261c006f401f545f2ff"
        .. "02400a225324e393cd123bc103e8a96144adda1df2a363898d35969175f83a160d116beb3677d1ce9cd0a651f6991fe3"
        .. "acbe5ac776f94e8db8edacef07b44bd07e2f02400db441755651d01b66d2842024bcd72ea26164c51ee09261f14388f1"
        .. "3d2be85a26df35aaa5ed3eb73e466bab9a897557aee630d7426189d2ddfb0f2eb429cdf902400d618bff1067f65b4347"
        .. "33eccea076b09ceb2c5cfe346bf552816343fd1b6d7c241e1452780180edea1d6cb997be4f366768c04e4b3fe576899f"
        .. "ceafa8944553"
    ),
    spki = bytes.from_hex(
      "30819e300d06092a864886f70d010101050003818c0030818802818001a602e2b9a53fab7648ffe0e3a13565e0e27117"
        .. "495a18447e376dcef72be42f9e607395fa2bb4f55a3f0d668243dbbc489abd7bb9d2db5c4af95ad6b3261286aeef2442"
        .. "94cb8e4a37a25227ca9cc5b547f11d3809030aa0415555b64500c94d10b9f88a79868c4564d9c376ec03d68a8d290dd8"
        .. "119c77f7d0be124cfe389d250203010001"
    ),
    rsa_public = bytes.from_hex(
      "30818802818001a602e2b9a53fab7648ffe0e3a13565e0e27117495a18447e376dcef72be42f9e607395fa2bb4f55a3f"
        .. "0d668243dbbc489abd7bb9d2db5c4af95ad6b3261286aeef244294cb8e4a37a25227ca9cc5b547f11d3809030aa04155"
        .. "55b64500c94d10b9f88a79868c4564d9c376ec03d68a8d290dd8119c77f7d0be124cfe389d250203010001"
    ),
  },
  {
    bits = 2048,
    pkcs1 = bytes.from_hex(
      "308204a302010002820101009dcfbce75df8a006cf37ac0fb919114bc7a47aa7454e28f3c0c9b6d462fdf38b343c1ace"
        .. "4b889cda0340d6e2f8e92a9300bfb98a247a92ce8761ba17771be1d93dfc98561ddb89d3df3b033c48c68332ee4450f5"
        .. "35543c8f94ca56e3dc6b76e185f85edaaa5b2a49c750dc00ded75ebdb766fad1977daeb9c7426642b823dce8336d260d"
        .. "dc7b469450ddc3c6e7e6463ba7f7ce9f2ebdb9418f319557d2914b9f2b6420ffe95522c3aa783384448764fdbe7d2466"
        .. "9937758ff811cb6a76878c5f6d96cd24632a0cdece4f76214637ba590474b481e3a32d509a51888afde51c53b50d2081"
        .. "c803d5a346542d6c3ffef68e00ae4a3ab1e83a1cbc09bbb497c3713f020301000102820100180df1afdc99889ef117fd"
        .. "d099b8b1f3b8972020fe05e7651c3642f985ab4ae3a58f21d0df1f903504f8eda844239a5b34ea8478038e71712c9e9f"
        .. "547351db2f976cb8b5abb06a865288f6b9ca2804188fcbf70121635925d39ab1fae27eb8ecb05486f4d2b1b9b4ec3e2d"
        .. "82ae74ea9a85699b82b61230bf5d9987e7d49496d7cab32fd382ecc8807776138fde886964a2974a1644aa4341736349"
        .. "ba4c171a749ddfe59fd532d2ac38cfa38a3d33c56bb3a5f2275cde6c7d669852a506c1aa24e7fdfdec4c75ac8c77c08c"
        .. "d11f23e5beee6d0f0528d76087bfdfe2932e15bb01d267eb3f515803d2af60f9ba4bcf8bbcf8f3d5b88a506075a39c0b"
        .. "365f06743102818100cba9e918a09ae9f9569d587f184256022a48adf8e456fd36cfec57c850fc5f2a8f7d6eb14ae43e"
        .. "30f51120cbf83a71ae97b92000f7d5aa48e40a9ae7e27638b98e1bf50c44690f08e1174018e43728d3d6df2bc63b3e5d"
        .. "1a57af0420bcde360b5c12e916f8e2ecc629e86fd94f1f87ec9ef08b0373236ed4f9de08ea718033f102818100c65d6b"
        .. "f72643efdd2f841ca896b3f84bbcdb3a15328ab77cdc2f2f8084e3e1053002f340ab6ac22e3d1d0db9cdc7c05d13f05e"
        .. "9f15d9559a774d0e1c1c9a5b3b501304d4d3ae383911c6a17eaa37e65ccc683a247cfb1b0a0e6aa399f10c33b33d586e"
        .. "0c37c47b5e1c989c4a5d512d09b0f57b24206a707bd7e912b00e20682f02818047491aa0971e8204d70f4df9766949a7"
        .. "8a5b542188f2f5c068b8a5e5248ba157c94fb31df543bc8cf04a657b5f503d9849dcef59c7658f2be23de0088818af34"
        .. "2b8c97920aa3e732496f14ed617bf91b64db4a7c21226bfe1b70d3f60d858dcf1e143467e907acae93de9abfaa553403"
        .. "5b828075dda82a53fb7d7f0b685ce25102818100b303cc5396ece8a32c2685d67f6a9b417e8639bcb788085f5e361720"
        .. "5ccd6a5d4c1edd78173a99533143ef072776855b7a8b0a59775653b2bac7875c4753e5d1794a30aa00fed12e6fa45a49"
        .. "fd43c55929ff45b97831050de644c6b03ea14c670d8da882ce313b448b7a0e51ee353bf7eb031ec6539abb38887986ab"
        .. "eb93c37102818077cb7536dbf700feabb514d33c120895b9f3575260643abf41dada1511508b30f357ffe422c417437f"
        .. "d31f45369913efa6c1cc9b926ba60370f52a367670931aec34218dfcb4f369887f1bc7d2b3a894a9e99fe55b498f3f17"
        .. "a333c5702a97c617748a23e9d2131825997db505c8c52242c52819bf72ee2bf73795583177a1b2"
    ),
    pkcs8 = bytes.from_hex(
      "308204bd020100300d06092a864886f70d0101010500048204a7308204a302010002820101009dcfbce75df8a006cf37"
        .. "ac0fb919114bc7a47aa7454e28f3c0c9b6d462fdf38b343c1ace4b889cda0340d6e2f8e92a9300bfb98a247a92ce8761"
        .. "ba17771be1d93dfc98561ddb89d3df3b033c48c68332ee4450f535543c8f94ca56e3dc6b76e185f85edaaa5b2a49c750"
        .. "dc00ded75ebdb766fad1977daeb9c7426642b823dce8336d260ddc7b469450ddc3c6e7e6463ba7f7ce9f2ebdb9418f31"
        .. "9557d2914b9f2b6420ffe95522c3aa783384448764fdbe7d24669937758ff811cb6a76878c5f6d96cd24632a0cdece4f"
        .. "76214637ba590474b481e3a32d509a51888afde51c53b50d2081c803d5a346542d6c3ffef68e00ae4a3ab1e83a1cbc09"
        .. "bbb497c3713f020301000102820100180df1afdc99889ef117fdd099b8b1f3b8972020fe05e7651c3642f985ab4ae3a5"
        .. "8f21d0df1f903504f8eda844239a5b34ea8478038e71712c9e9f547351db2f976cb8b5abb06a865288f6b9ca2804188f"
        .. "cbf70121635925d39ab1fae27eb8ecb05486f4d2b1b9b4ec3e2d82ae74ea9a85699b82b61230bf5d9987e7d49496d7ca"
        .. "b32fd382ecc8807776138fde886964a2974a1644aa4341736349ba4c171a749ddfe59fd532d2ac38cfa38a3d33c56bb3"
        .. "a5f2275cde6c7d669852a506c1aa24e7fdfdec4c75ac8c77c08cd11f23e5beee6d0f0528d76087bfdfe2932e15bb01d2"
        .. "67eb3f515803d2af60f9ba4bcf8bbcf8f3d5b88a506075a39c0b365f06743102818100cba9e918a09ae9f9569d587f18"
        .. "4256022a48adf8e456fd36cfec57c850fc5f2a8f7d6eb14ae43e30f51120cbf83a71ae97b92000f7d5aa48e40a9ae7e2"
        .. "7638b98e1bf50c44690f08e1174018e43728d3d6df2bc63b3e5d1a57af0420bcde360b5c12e916f8e2ecc629e86fd94f"
        .. "1f87ec9ef08b0373236ed4f9de08ea718033f102818100c65d6bf72643efdd2f841ca896b3f84bbcdb3a15328ab77cdc"
        .. "2f2f8084e3e1053002f340ab6ac22e3d1d0db9cdc7c05d13f05e9f15d9559a774d0e1c1c9a5b3b501304d4d3ae383911"
        .. "c6a17eaa37e65ccc683a247cfb1b0a0e6aa399f10c33b33d586e0c37c47b5e1c989c4a5d512d09b0f57b24206a707bd7"
        .. "e912b00e20682f02818047491aa0971e8204d70f4df9766949a78a5b542188f2f5c068b8a5e5248ba157c94fb31df543"
        .. "bc8cf04a657b5f503d9849dcef59c7658f2be23de0088818af342b8c97920aa3e732496f14ed617bf91b64db4a7c2122"
        .. "6bfe1b70d3f60d858dcf1e143467e907acae93de9abfaa5534035b828075dda82a53fb7d7f0b685ce25102818100b303"
        .. "cc5396ece8a32c2685d67f6a9b417e8639bcb788085f5e3617205ccd6a5d4c1edd78173a99533143ef072776855b7a8b"
        .. "0a59775653b2bac7875c4753e5d1794a30aa00fed12e6fa45a49fd43c55929ff45b97831050de644c6b03ea14c670d8d"
        .. "a882ce313b448b7a0e51ee353bf7eb031ec6539abb38887986abeb93c37102818077cb7536dbf700feabb514d33c1208"
        .. "95b9f3575260643abf41dada1511508b30f357ffe422c417437fd31f45369913efa6c1cc9b926ba60370f52a36767093"
        .. "1aec34218dfcb4f369887f1bc7d2b3a894a9e99fe55b498f3f17a333c5702a97c617748a23e9d2131825997db505c8c5"
        .. "2242c52819bf72ee2bf73795583177a1b2"
    ),
    spki = bytes.from_hex(
      "30820122300d06092a864886f70d01010105000382010f003082010a02820101009dcfbce75df8a006cf37ac0fb91911"
        .. "4bc7a47aa7454e28f3c0c9b6d462fdf38b343c1ace4b889cda0340d6e2f8e92a9300bfb98a247a92ce8761ba17771be1"
        .. "d93dfc98561ddb89d3df3b033c48c68332ee4450f535543c8f94ca56e3dc6b76e185f85edaaa5b2a49c750dc00ded75e"
        .. "bdb766fad1977daeb9c7426642b823dce8336d260ddc7b469450ddc3c6e7e6463ba7f7ce9f2ebdb9418f319557d2914b"
        .. "9f2b6420ffe95522c3aa783384448764fdbe7d24669937758ff811cb6a76878c5f6d96cd24632a0cdece4f76214637ba"
        .. "590474b481e3a32d509a51888afde51c53b50d2081c803d5a346542d6c3ffef68e00ae4a3ab1e83a1cbc09bbb497c371"
        .. "3f0203010001"
    ),
    rsa_public = bytes.from_hex(
      "3082010a02820101009dcfbce75df8a006cf37ac0fb919114bc7a47aa7454e28f3c0c9b6d462fdf38b343c1ace4b889c"
        .. "da0340d6e2f8e92a9300bfb98a247a92ce8761ba17771be1d93dfc98561ddb89d3df3b033c48c68332ee4450f535543c"
        .. "8f94ca56e3dc6b76e185f85edaaa5b2a49c750dc00ded75ebdb766fad1977daeb9c7426642b823dce8336d260ddc7b46"
        .. "9450ddc3c6e7e6463ba7f7ce9f2ebdb9418f319557d2914b9f2b6420ffe95522c3aa783384448764fdbe7d2466993775"
        .. "8ff811cb6a76878c5f6d96cd24632a0cdece4f76214637ba590474b481e3a32d509a51888afde51c53b50d2081c803d5"
        .. "a346542d6c3ffef68e00ae4a3ab1e83a1cbc09bbb497c3713f0203010001"
    ),
  },
}
local MESSAGE = "0123456789abcdefFEDCBA9876543210"

--- Signature vectors for PRIVATE_DER over MESSAGE, from OpenSSL 4.1.1 with the
--- same key (PKCS #1 v1.5 signing is deterministic):
---   openssl dgst -sha256 -sign k.pem msg                                  (SIGNATURE_SHA256)
---   openssl dgst -sha512 -sign k.pem msg                                  (SIGNATURE_SHA512)
---   openssl dgst -sha1 -binary msg > digest                               (SHA1_DIGEST)
---   openssl pkeyutl -sign -inkey k.pem -pkeyopt rsa_padding_mode:pkcs1
---     -pkeyopt digest:sha1 -in digest                                     (SIGNATURE_SHA1)
--- and from a 512-bit key (SMALL_DER) over MESSAGE with SHA-256. SIGNATURE_EMPTY
--- and SIGNATURE_111 are `openssl dgst -sha256`/`-sha512 -sign` over the empty
--- message and 111 bytes of "a".
local SHA1_DIGEST = bytes.from_hex("9cf1e746e4db964e3dfa5d7a0c38842e780764bb")
local SIGNATURE_SHA256 = bytes.from_hex(
  "53c20f6e8d9848b2c2c9bfa540ba6cbca4ea24646a2182fe3e5fe97026db1d1289e12df8043049997cf6d3b235092efa3886ac46d257f20b49"
    .. "c369e2d859abe66d97d48af488bc8abdc0a1ca39274e17de01181373a8500533a03faadd39c40f5b127006f0d652dfaa99aa723a8e81d55e"
    .. "6b90e1cba42c3a49e154f36ba3d869"
)
local SIGNATURE_SHA512 = bytes.from_hex(
  "b0ebdb2010b2bc37a87b8e808271ecf9bd7a107a26de2375beb24511009dd81b61c889bb9acac55d4c7dcd29c7f9becbabb9acd5e5208df548"
    .. "b2337116539ec145ae83200ba5dfe773a0b72463aba672a45b604cf0f2d1056091f95f1aa05bab856d0adcc761f06e5484dc772aa78c9923"
    .. "2ede8f0b85c0bab009aa9bcddc6014"
)
local SIGNATURE_SHA1 = bytes.from_hex(
  "b80cdba652c57637c283e5dcbd699967a13517422b24e0da20f4242e5d7574667d50584f2653a79e86ef189b4d601cd4f53a3969cc07959043"
    .. "bda39d0b423175b26d80effc91f6c42e09f014f45a6c809b11e2bf05472998d03681f2645f76add7f6478b3d3805dd15e07c1afb469550bf"
    .. "d8dfb8dfb3d40cdb4f9c7472983162"
)
local SIGNATURE_EMPTY = bytes.from_hex(
  "0947744f8c078f555e618ff1d628865ce2568d5e228014b72e6dafc62a6e29ee6748b0b726dca917e6104559be5de6d1558bbf1371baeb6d0b"
    .. "f3ff6f127fc0cf573f9b6663f94016203847b27f85bcdf6a4c783d045cb1de415d25dae3579f10d547965651219187f83de8a5a9c4cbc05"
    .. "19e018a0150540a3244e74d6ed0406b"
)
local SIGNATURE_111 = bytes.from_hex(
  "13ef97f7fddec57da85979c5c2c19ecbe4adc9c7ef9e32713a6ca9efd2f16f3daefba99daee1c518be2d7222444f33bcceacec53b6e2aa2adc"
    .. "58fa9024886b41b70ee5b7cc84bdf4180340eebd02b5121b5c5670d7a48b480503cdcc68f342cc0868d74c9b40f8be8c1b3996a90e64e992"
    .. "8f9cbece9441847f4fe0d4a8591139"
)
local SMALL_DER = bytes.from_hex(
  "3082013b020100024100e708ed2a95c84eba210d52c8ae80a107829f0cae40b69793249b32eecbefedc09d74ec82aee34dae7c720ac007463"
    .. "957b969f9e1aa10d67e24cbca84ff2cab4f0203010001024100a78b82aafa5a7c356118cf6b379992ade69d3f4df3223783feed0a1fc107"
    .. "ab4b3e6456753ff286a8b584a6667ad7aad3177c397e297d7991dfa3919321ed52d9022100f59768ba261545ca0c6d9c3b4c78b5903723"
    .. "1ee1cface17cb331c99035c8f195022100f0d395425309f22dae58d0d07cff912d3805fcadb73d9dc2928ae0a66d86f853022100c852bd"
    .. "6101895e88c5846ee84ba3366e311b5ba8536eafeab87c06eeb38079d50220135518dd4b27383ebc893ab211e6be33c01492f52b09923985"
    .. "640aa6b1922d2b02201c447018d3a0e3adf317a76169b8092713f4dfaf288fb843e0e96f5e997e30c1"
)
local SIGNATURE_SMALL = bytes.from_hex(
  "993cff40fb029f34580bb052d5cadccd9ad8c0b47d09caa1558582a7cde75f3d792e9eaaf4149c96557eb7841936ff4c43d2a71009730eb840"
    .. "fcb9f0ca92a1ff"
)

-- Measured on a controller 2026-12-18 (OS 4.3.x, lua-openssl 0.8.5, OpenSSL 3.1.4)
-- with a throwaway 1024-bit key (TOKEN_DER, `openssl rsa -traditional -outform DER`):
-- `C4:PKEYSign` over TOKEN_DIGEST as an already-computed SHA-1 digest gave
-- SIGNATURE_TOKEN_DIGEST, and `key:sign(TOKEN_DIGEST, "sha1")`, which hashes its
-- input first, gave SIGNATURE_TOKEN_HASHED. `openssl rsautl -verify -raw` shows the
-- DigestInfo around the raw TOKEN_DIGEST in the first and around its SHA-1
-- (a8b93257fea90bba13ede78f0db2d81ae4173c19) in the second.
local TOKEN_DIGEST = bytes.from_hex("0102030405060708090a0102030405060708090a")
local TOKEN_DER = bytes.from_hex(
  "3082025c02010002818100da380d722cf4f396edd22b4137033cebd08a670e4ccfbeb6e38f5c214996d0a6555cfb958488eb"
    .. "9dee6a1bb3ab7eceacb5cbf88d6e938ddfd10c59a43d5e23790ef05605303e1b0ca26626510bbde26e71137fc2757c62ef9e"
    .. "68c6d78d9765a9daeebf4763eae14cbb362f079615054e19f35d6c2a1a98ef7ef6cc0cb463c1e1020301000102818033c0ed"
    .. "7771b01a81661fdd405742be55131d6ff9954003f42e1e16f49216619fc1490f25d3cc014d7078dbdf0dc24253f5bdcd5205"
    .. "b29b0844f50fe182e86bb2df07649bf266e82dcfcc9daa96e0368cff9cf9502e78ac9629c365a5a2324933be82738981a686"
    .. "1bc88ffaaab3c433686bad91658147840412a41efd1354434d024100fae466fafe381345bf75e346318126d1220e80f9079e"
    .. "a274f1e00d920e1646a0381009b4381ea77e484c0fc126dbcc16297dd3540533f5359ca2cc2d2885ec53024100dea95d38b0"
    .. "f6afd453a38081b5f08cd188a230b8fec68710e0ead4d375972b28cd9317bd486c41ac9b88d80fed3955ffa4553d5b7b0a7d"
    .. "a73a8e9b7fc831327b024100d233a2840f91f3b3b02198f52a6cc694d92fc5a6df576d4d05896e553c3035a3eed4a10cb928"
    .. "15b49be5fe1d19ed7523ec475b533db8b66ce07b150d90b203b9024074e5c80a6665ece3f55146bb52b0cacd8b0553bd1c0d"
    .. "5085dcff8ce2c3beacab0c5aa840f8cfd51ef0bd446a002a74eaf4f4c774cac1343ce2b2521321202b1702405cb697df74ac"
    .. "7f37172b60f31a085863a4c0eaf55c7e75a49807a0e4d60c2407c370e6273c4283a7eb93259a8d42342f101f3a92e5a743e0"
    .. "bb5365595d671a4d"
)
local SIGNATURE_TOKEN_DIGEST = bytes.from_hex(
  "6937a5d8b4074e6370f1454b9a8d1fb87b92476df581e0c2dc2e985cb759170a2ce4cc6e691f55c383a29c5b2a02e5e8ba07"
    .. "d5e8e0f2f0ff6a02545765164575c3ac3bb938f05375d4a7df8b47e759d157187ffebec0ce1cf0b57a574b1865a7ce26373d"
    .. "9d418d3b59e33f6c65ce92366205fb948dec6c8e11318deb83b0196d"
)
local SIGNATURE_TOKEN_HASHED = bytes.from_hex(
  "01eb907ad0894b9509fb5184d855626349bba3e075f2525ff3296382afce48214463545f1b0b34173085597e7027adf20a9a"
    .. "db29c0dfeadd38319403ff1bc1e976bc4fcc88a6dc239f97ed65deb09760e166e9b452d5247f1829feab6dc8334d28d8ebeb"
    .. "e1267fa46f3b965060b9268e5ba0bddb96d0e3b36144d4786eed4f96"
)

-- DigestInfo prefix for SHA-256 (RFC 8017 section 9.2 note 1), for the forgeries below.
local SHA256_PREFIX = bytes.from_hex("3031300d060960864801650304020105000420")

--- Raw RSA on an encoded message block, for blocks OpenSSL would not make.
--- @param key RsaPrivateKey
--- @param block string
--- @return string
local function raw_encrypt(key, block)
  local k = bignum.byte_length(key.n)
  return bignum.to_bytes(bignum.mod_exp(bignum.from_bytes(block), key.e, key.n), k)
end

--- Raw RSA with the private exponent on a block of the modulus length: how a
--- signature is made over an EM that `sign_*` would never produce.
--- @param key RsaPrivateKey
--- @param block string
--- @return string
local function raw_sign(key, block)
  local k = bignum.byte_length(key.n)
  return bignum.to_bytes(bignum.mod_exp(bignum.from_bytes(block), key.d, key.n), k)
end

--- A PKCS #1 v1.5 type 2 block around `message`, with a fixed nonzero padding.
--- @param key RsaPrivateKey
--- @param message string
--- @param padding? string
--- @return string
local function pad(key, message, padding)
  local k = bignum.byte_length(key.n)
  padding = padding or string_rep("\171", k - 3 - #message)
  return "\0\2" .. padding .. "\0" .. message
end

--- Run the RSA self-test.
--- @return boolean result True if all tests pass, false otherwise
local function selftest()
  local passed = 0
  local total = 0

  --- Record one result; a function that raises counts as a failure.
  --- @param name string
  --- @param result boolean|fun(): boolean
  local function check(name, result)
    total = total + 1
    if type(result) == "function" then
      local ok, value = pcall(result)
      result = ok and value == true
    end
    if result == true then
      print("  ✅ PASS: " .. name)
      passed = passed + 1
    else
      print("  ❌ FAIL: " .. name)
    end
  end

  print("Running RSA known-answer tests (mod_exp via " .. (rsa.is_accelerated() and "OpenSSL" or "pure Lua") .. ")...")
  local key = rsa.private_key_from_der(PRIVATE_DER)
  check("reads OpenSSL's RSAPrivateKey", key ~= nil)
  if key == nil then
    print(string.format("\nRSA: %d/%d tests passed", passed, total))
    return false
  end
  check("writes it back byte for byte", rsa.private_key_der(key) == PRIVATE_DER)
  check("its SubjectPublicKeyInfo matches OpenSSL's", rsa.public_key_der(key) == PUBLIC_DER)
  check("decrypts OpenSSL's PKCS #1 v1.5 ciphertext", rsa.decrypt_pkcs1(key, CIPHERTEXT) == MESSAGE)

  print("\nRunning RSA decryption failure tests...")
  check("an empty message decrypts", function()
    return rsa.decrypt_pkcs1(key, raw_encrypt(key, pad(key, ""))) == ""
  end)
  check("a ciphertext of the wrong length is refused", function()
    local plain, err = rsa.decrypt_pkcs1(key, CIPHERTEXT:sub(2))
    return plain == nil and err == "rsa: decryption error"
  end)
  check("a ciphertext not below the modulus is refused", function()
    return rsa.decrypt_pkcs1(key, string_rep("\255", 128)) == nil
  end)
  check("a block type other than 2 is refused", function()
    local block = "\0\1" .. pad(key, MESSAGE):sub(3)
    return rsa.decrypt_pkcs1(key, raw_encrypt(key, block)) == nil
  end)
  check("padding shorter than 8 bytes is refused", function()
    local message = string_rep("m", 128 - 3 - 7)
    return rsa.decrypt_pkcs1(key, raw_encrypt(key, pad(key, message, string_rep("\171", 7)))) == nil
  end)
  check("a block with no separator is refused", function()
    return rsa.decrypt_pkcs1(key, raw_encrypt(key, "\0\2" .. string_rep("\171", 126))) == nil
  end)
  check("a malformed private key is refused", function()
    return rsa.private_key_from_der(PRIVATE_DER:sub(1, -2)) == nil
      and rsa.private_key_from_der(PUBLIC_DER) == nil
      and rsa.private_key_from_der("") == nil
  end)

  print("\nRunning RSA DER decoding tests...")
  local internal = rsa._internal
  local der, der_integer, der_sequence = internal.der, internal.der_integer, internal.der_sequence
  local one = bignum.one()
  local ALGORITHM = "\48\13\6\9\42\134\72\134\247\13\1\1\1\5\0"

  --- @param x BigNum
  --- @param delta integer
  --- @return BigNum
  local function plus(x, delta)
    return bignum.add(x, bignum.from_number(delta))
  end

  --- An RSAPrivateKey whose fields come from `key` unless `over` names them, as
  --- a BigNum or as the raw body of the INTEGER.
  --- @param over? table
  --- @param version? string
  --- @return string
  local function pkcs1(over, version)
    over = over or {}
    local items = { der(0x02, version or "\0") }
    for _, name in ipairs({ "n", "e", "d", "p", "q", "dp", "dq", "qinv" }) do
      local value = over[name] or key[name]
      items[#items + 1] = type(value) == "string" and der(0x02, value) or der_integer(value)
    end
    return der_sequence(items)
  end

  --- @param inner string
  --- @param version? string
  --- @param algorithm? string
  --- @return string
  local function pkcs8(inner, version, algorithm)
    return der_sequence({ der(0x02, version or "\0"), algorithm or ALGORITHM, der(0x04, inner) })
  end

  local rsa_public_body = der_sequence({ der_integer(key.n), der_integer(key.e) })

  --- @param algorithm? string
  --- @param bits? string
  --- @return string
  local function spki(algorithm, bits)
    return der_sequence({ algorithm or ALGORITHM, bits or der(0x03, "\0" .. rsa_public_body) })
  end

  --- True when `decode(input)` refuses with exactly `message`.
  --- @param decode fun(s: string): any, string|nil
  --- @param input string
  --- @param message string
  --- @return boolean
  local function refuses(decode, input, message)
    local value, err = decode(input)
    if value ~= nil or err ~= message then
      print("    got: " .. tostring(err))
    end
    return value == nil and err == message
  end

  --- @param a RsaPrivateKey
  --- @param b RsaPrivateKey
  --- @return boolean
  local function same_key(a, b)
    for _, name in ipairs({ "n", "e", "d", "p", "q", "dp", "dq", "qinv" }) do
      if not bignum.equals(a[name], b[name]) then
        return false
      end
    end
    return true
  end

  for _, vector in ipairs(VECTORS) do
    local label = vector.bits .. "-bit OpenSSL key: "
    local private = rsa.private_key_from_der(vector.pkcs1)
    check(label .. "RSAPrivateKey decodes and re-encodes byte for byte", function()
      return private ~= nil and rsa.private_key_der(private) == vector.pkcs1
    end)
    check(label .. "PKCS #8 decodes to the same key", function()
      local wrapped = rsa.private_key_from_pkcs8_der(vector.pkcs8)
      return private ~= nil and wrapped ~= nil and same_key(private, wrapped)
    end)
    check(label .. "SubjectPublicKeyInfo decodes and matches the private key", function()
      local public = rsa.public_key_from_der(vector.spki)
      return private ~= nil
        and public ~= nil
        and bignum.equals(public.n, private.n)
        and bignum.equals(public.e, private.e)
        and rsa.public_key_der(public) == vector.spki
    end)
    check(label .. "RSAPublicKey decodes to the same values", function()
      local public = rsa.public_key_from_pkcs1_der(vector.rsa_public)
      local from_spki = rsa.public_key_from_der(vector.spki)
      return public ~= nil
        and from_spki ~= nil
        and bignum.equals(public.n, from_spki.n)
        and bignum.equals(public.e, from_spki.e)
    end)
  end

  check("the 1024-bit key's SubjectPublicKeyInfo decodes", function()
    local public = rsa.public_key_from_der(PUBLIC_DER)
    return public ~= nil and bignum.equals(public.n, key.n) and bignum.equals(public.e, key.e)
  end)
  check("decode(encode(key)) is the key for freshly generated keys", function()
    for _ = 1, 3 do
      local fresh = rsa.generate(512)
      local again = rsa.private_key_from_der(rsa.private_key_der(fresh))
      local wrapped = rsa.private_key_from_pkcs8_der(pkcs8(rsa.private_key_der(fresh)))
      local public = rsa.public_key_from_der(rsa.public_key_der(fresh))
      if
        again == nil
        or wrapped == nil
        or public == nil
        or not same_key(again, fresh)
        or not same_key(wrapped, fresh)
        or not bignum.equals(public.n, fresh.n)
        or not bignum.equals(public.e, fresh.e)
      then
        return false
      end
    end
    return true
  end)

  print("\nRunning RSA DER decoding rejection tests...")
  local from_pkcs1, from_pkcs8, from_spki, from_public =
    rsa.private_key_from_der, rsa.private_key_from_pkcs8_der, rsa.public_key_from_der, rsa.public_key_from_pkcs1_der
  check("a built RSAPrivateKey is accepted", from_pkcs1(pkcs1()) ~= nil)
  check("a built PrivateKeyInfo is accepted", from_pkcs8(pkcs8(pkcs1())) ~= nil)
  check("a built SubjectPublicKeyInfo is accepted", from_spki(spki()) ~= nil)
  check("a zero byte before 0x80 is the minimal INTEGER", function()
    local public = from_public(der_sequence({ der(0x02, "\0\128\1"), der_integer(bignum.from_number(3)) }))
    return public ~= nil and bignum.equals(public.n, bignum.from_number(32769))
  end)

  -- Wrong tags
  check(
    "reject: an RSAPrivateKey that is not a SEQUENCE",
    refuses(from_pkcs1, "\49" .. PRIVATE_DER:sub(2), "rsa: unexpected DER tag")
  )
  check(
    "reject: a version that is not an INTEGER",
    refuses(from_pkcs1, der_sequence({ der(0x04, "\0") }), "rsa: unexpected DER tag")
  )
  check(
    "reject: a SubjectPublicKeyInfo whose key is not a BIT STRING",
    refuses(from_spki, spki(nil, der(0x04, "\0" .. rsa_public_body)), "rsa: unexpected DER tag")
  )
  check(
    "reject: a PrivateKeyInfo whose key is not an OCTET STRING",
    refuses(from_pkcs8, der_sequence({ der(0x02, "\0"), ALGORITHM, der(0x03, "\0") }), "rsa: unexpected DER tag")
  )
  check(
    "reject: an RSAPublicKey that is not a SEQUENCE",
    refuses(from_public, "\49" .. rsa_public_body:sub(2), "rsa: unexpected DER tag")
  )

  -- Length forms (X.690 section 10.1)
  check(
    "reject: an indefinite length",
    refuses(from_pkcs1, "\48\128" .. PRIVATE_DER:sub(5) .. "\0\0", "rsa: DER length is indefinite")
  )
  check(
    "reject: a long form for a length below 128",
    refuses(from_public, "\48\129\6\2\1\5\2\1\3", "rsa: DER length is not minimal")
  )
  check(
    "reject: a long-form length with a leading zero byte",
    refuses(from_pkcs1, "\48\130\0\200" .. PRIVATE_DER:sub(5), "rsa: DER length has a leading zero byte")
  )
  check(
    "reject: a length of more than four bytes",
    refuses(from_pkcs1, "\48\133\0\0\0\2\93" .. PRIVATE_DER:sub(5), "rsa: DER length is too long")
  )
  check("reject: a long form for a length below 128 inside the key", function()
    local seq = der_sequence({ "\2\129\1\0" })
    return refuses(from_pkcs1, seq, "rsa: DER length is not minimal")
  end)

  -- INTEGER encoding (X.690 section 8.3)
  check("reject: an empty INTEGER", refuses(from_pkcs1, pkcs1({ n = "" }), "rsa: INTEGER is empty"))
  check("reject: a negative INTEGER", refuses(from_pkcs1, pkcs1({ e = "\255" }), "rsa: INTEGER is negative"))
  check(
    "reject: a negative modulus",
    refuses(from_pkcs1, pkcs1({ n = "\128" .. bignum.to_bytes(key.n):sub(2) }), "rsa: INTEGER is negative")
  )
  check(
    "reject: an INTEGER with a redundant leading zero",
    refuses(from_pkcs1, pkcs1({ e = "\0\1\0\1" }), "rsa: INTEGER is not minimal")
  )
  check("reject: a zero byte before 0x7f", refuses(from_pkcs1, pkcs1({ e = "\0\127" }), "rsa: INTEGER is not minimal"))
  check("reject: a negative version", refuses(from_pkcs1, pkcs1(nil, "\255"), "rsa: INTEGER is negative"))

  -- Trailing bytes
  check(
    "reject: bytes after an RSAPrivateKey",
    refuses(from_pkcs1, PRIVATE_DER .. "\0", "rsa: trailing bytes after the DER element")
  )
  check(
    "reject: bytes after a SubjectPublicKeyInfo",
    refuses(from_spki, PUBLIC_DER .. "\0", "rsa: trailing bytes after the DER element")
  )
  check("reject: an extra INTEGER after the last field", function()
    local items = pkcs1()
    local body = items:sub(5) .. der_integer(one)
    return refuses(from_pkcs1, der_sequence({ body }), "rsa: unexpected data after the last field")
  end)
  check(
    "reject: an RSAPublicKey with a third value",
    refuses(
      from_public,
      der_sequence({ der_integer(key.n), der_integer(key.e), der_integer(one) }),
      "rsa: unexpected data after the last field"
    )
  )
  check(
    "reject: data after the BIT STRING of a SubjectPublicKeyInfo",
    refuses(
      from_spki,
      der_sequence({ ALGORITHM, der(0x03, "\0" .. rsa_public_body), "\5\0" }),
      "rsa: unexpected data after the public key"
    )
  )
  check(
    "reject: data after the key of a PrivateKeyInfo",
    refuses(
      from_pkcs8,
      der_sequence({ der(0x02, "\0"), ALGORITHM, der(0x04, pkcs1()), "\160\0" }),
      "rsa: unexpected data after the private key"
    )
  )

  -- AlgorithmIdentifier
  check(
    "reject: an algorithm that is not rsaEncryption",
    refuses(from_spki, spki("\48\13\6\9\42\134\72\134\247\13\1\1\5\5\0"), "rsa: the algorithm is not rsaEncryption")
  )
  check("reject: an algorithm OID that is not an OID", refuses(from_spki, spki("\48\2\5\0"), "rsa: unexpected DER tag"))
  check(
    "reject: a PrivateKeyInfo algorithm that is not rsaEncryption",
    refuses(
      from_pkcs8,
      pkcs8(pkcs1(), nil, "\48\11\6\7\42\134\72\206\61\2\1\5\0"),
      "rsa: the algorithm is not rsaEncryption"
    )
  )
  check(
    "reject: parameters that are not NULL",
    refuses(from_spki, spki("\48\13\6\9\42\134\72\134\247\13\1\1\1\4\0"), "rsa: the algorithm parameters are not NULL")
  )
  check(
    "reject: a NULL that has contents",
    refuses(
      from_spki,
      spki("\48\14\6\9\42\134\72\134\247\13\1\1\1\5\1\0"),
      "rsa: the algorithm parameters are not NULL"
    )
  )
  check(
    "reject: absent parameters",
    refuses(from_spki, spki("\48\11\6\9\42\134\72\134\247\13\1\1\1"), "rsa: the algorithm parameters are not NULL")
  )
  check(
    "reject: bytes after the NULL parameters",
    refuses(
      from_spki,
      spki("\48\15\6\9\42\134\72\134\247\13\1\1\1\5\0\5\0"),
      "rsa: the algorithm parameters are not NULL"
    )
  )
  check(
    "reject: a BIT STRING with unused bits",
    refuses(from_spki, spki(nil, der(0x03, "\1" .. rsa_public_body)), "rsa: the BIT STRING has unused bits")
  )

  -- Versions
  check(
    "reject: RSAPrivateKey version 1 (multi-prime)",
    refuses(from_pkcs1, pkcs1(nil, "\1"), "rsa: only version 0 (two-prime) RSAPrivateKey is supported")
  )
  check(
    "reject: PrivateKeyInfo version 1",
    refuses(from_pkcs8, pkcs8(pkcs1(), "\1"), "rsa: only version 0 PrivateKeyInfo is supported")
  )

  -- Key consistency (RFC 8017 section 3.2)
  check(
    "reject: a prime below 3",
    refuses(from_pkcs1, pkcs1({ p = "\2", q = "\7", n = "\14" }), "rsa: a prime is below 3")
  )
  check("reject: n that is not p * q", refuses(from_pkcs1, pkcs1({ n = plus(key.n, 2) }), "rsa: n is not p * q"))
  check(
    "reject: an even modulus",
    refuses(from_pkcs1, pkcs1({ p = "\4", q = "\5", n = "\20", e = "\3" }), "rsa: the modulus is even")
  )
  check(
    "reject: a public exponent below 3",
    refuses(
      from_pkcs1,
      pkcs1({ p = "\5", q = "\7", n = "\35", e = "\1" }),
      "rsa: the public exponent is outside [3, n - 1]"
    )
  )
  check(
    "reject: a public exponent not below n",
    refuses(
      from_pkcs1,
      pkcs1({ p = "\5", q = "\7", n = "\35", e = "\35" }),
      "rsa: the public exponent is outside [3, n - 1]"
    )
  )
  check(
    "reject: qinv that is not below p",
    refuses(from_pkcs1, pkcs1({ qinv = bignum.add(key.qinv, key.p) }), "rsa: qinv is not below p")
  )
  check(
    "reject: a zero modulus in an RSAPublicKey",
    refuses(from_public, "\48\6\2\1\0\2\1\3", "rsa: the public exponent is outside [3, n - 1]")
  )
  check(
    "reject: a zero modulus in a SubjectPublicKeyInfo",
    refuses(from_spki, spki(nil, der(0x03, "\0\48\6\2\1\0\2\1\3")), "rsa: the public exponent is outside [3, n - 1]")
  )
  check(
    "reject: dp that is not d mod (p - 1)",
    refuses(from_pkcs1, pkcs1({ dp = plus(key.dp, 1) }), "rsa: dp is not d mod (p - 1)")
  )
  check(
    "reject: dq that is not d mod (q - 1)",
    refuses(from_pkcs1, pkcs1({ dq = plus(key.dq, 1) }), "rsa: dq is not d mod (q - 1)")
  )
  check(
    "reject: qinv that is not q^-1 mod p",
    refuses(from_pkcs1, pkcs1({ qinv = plus(key.qinv, 1) }), "rsa: qinv is not the inverse of q modulo p")
  )
  check("reject: d with e * d not 1 modulo p - 1", function()
    local d = plus(key.d, 1)
    local p1, q1 = bignum.sub(key.p, one), bignum.sub(key.q, one)
    return refuses(
      from_pkcs1,
      pkcs1({ d = d, dp = bignum.mod(d, p1), dq = bignum.mod(d, q1) }),
      "rsa: e * d is not 1 modulo p - 1"
    )
  end)
  check("reject: d with e * d not 1 modulo q - 1", function()
    local p1, q1 = bignum.sub(key.p, one), bignum.sub(key.q, one)
    local d = bignum.add(key.d, p1)
    return refuses(
      from_pkcs1,
      pkcs1({ d = d, dp = bignum.mod(d, p1), dq = bignum.mod(d, q1) }),
      "rsa: e * d is not 1 modulo q - 1"
    )
  end)
  check(
    "reject: an inconsistent key inside a PrivateKeyInfo",
    refuses(from_pkcs8, pkcs8(pkcs1({ n = plus(key.n, 2) })), "rsa: n is not p * q")
  )
  check(
    "reject: an RSAPublicKey with an even modulus",
    refuses(
      from_public,
      der_sequence({ der_integer(bignum.from_number(20)), der_integer(bignum.from_number(3)) }),
      "rsa: the modulus is even"
    )
  )
  check(
    "reject: an RSAPublicKey with an exponent of 1",
    refuses(
      from_public,
      der_sequence({ der_integer(key.n), der_integer(one) }),
      "rsa: the public exponent is outside [3, n - 1]"
    )
  )

  -- Truncation
  check(
    "reject: an RSAPrivateKey missing its last byte",
    refuses(from_pkcs1, PRIVATE_DER:sub(1, -2), "rsa: DER is truncated")
  )
  check("reject: an empty input", refuses(from_pkcs1, "", "rsa: DER is truncated"))
  check("reject: a tag with no length", refuses(from_pkcs1, "\48", "rsa: DER is truncated"))
  check("reject: a long-form length cut short", refuses(from_pkcs1, "\48\130\2", "rsa: DER is truncated"))
  check(
    "reject: a SubjectPublicKeyInfo missing its last byte",
    refuses(from_spki, PUBLIC_DER:sub(1, -2), "rsa: DER is truncated")
  )
  check(
    "reject: a sequence with too few fields",
    refuses(from_pkcs1, der_sequence({ der_integer(bignum.zero()), der_integer(key.n) }), "rsa: DER is truncated")
  )
  check("reject: input that is not a string", function()
    --- @diagnostic disable-next-line: param-type-mismatch -- the wrong type is the test
    local value, err = rsa.private_key_from_der(nil)
    return value == nil and err == "rsa: DER must be a string"
  end)

  check("no small DER shape makes a decoder raise", function()
    local shapes = { "\0", "\1", "\2", "\3", "\255", "" }
    local names = { "n", "e", "d", "p", "q", "dp", "dq", "qinv" }
    local inputs = {}
    for _, a in ipairs(shapes) do
      for _, b in ipairs(shapes) do
        local pair = der_sequence({ der(0x02, a), der(0x02, b) })
        inputs[#inputs + 1] = pair
        inputs[#inputs + 1] = spki(nil, der(0x03, "\0" .. pair))
      end
    end
    for _, name in ipairs(names) do
      for _, a in ipairs(shapes) do
        inputs[#inputs + 1] = pkcs1({ [name] = a })
        inputs[#inputs + 1] = pkcs8(pkcs1({ [name] = a }))
        local all = {}
        for _, other in ipairs(names) do
          all[other] = a
        end
        inputs[#inputs + 1] = pkcs1(all)
      end
    end
    for _, input in ipairs(inputs) do
      for _, decode in ipairs({ from_pkcs1, from_pkcs8, from_spki, from_public }) do
        if not pcall(decode, input) then
          return false
        end
      end
    end
    return true
  end)

  print("\nRunning RSA key generation tests...")
  local steps = 0
  local started = os.clock()
  local generated = rsa.generate(1024, {
    step = function()
      steps = steps + 1
    end,
  })
  print(string.format("  (a 1024-bit key in %.2f s)", os.clock() - started))
  check("the modulus is 1024 bits", bignum.bit_length(generated.n) == 1024)
  check("the primes multiply to it", bignum.equals(bignum.mul(generated.p, generated.q), generated.n))
  check("the public exponent is 65537", bignum.equals(generated.e, bignum.from_number(65537)))
  check("e * d is 1 modulo p - 1 and q - 1", function()
    local ed = bignum.mul(generated.e, generated.d)
    return bignum.equals(bignum.mod(ed, bignum.sub(generated.p, one)), one)
      and bignum.equals(bignum.mod(ed, bignum.sub(generated.q, one)), one)
  end)
  check("qinv is the inverse of q modulo p", function()
    return bignum.equals(bignum.mod_mul(generated.q, generated.qinv, generated.p), one)
  end)
  check("a message encrypted to it decrypts", function()
    return rsa.decrypt_pkcs1(generated, raw_encrypt(generated, pad(generated, MESSAGE))) == MESSAGE
  end)
  check("it survives a DER round trip", function()
    local again = rsa.private_key_from_der(rsa.private_key_der(generated))
    return again ~= nil and rsa.public_key_der(again) == rsa.public_key_der(generated)
  end)
  check("the step callback ran", steps > 0)
  check("two keys differ", function()
    return not bignum.equals(rsa.generate(512).n, rsa.generate(512).n)
  end)
  check("a bad key length raises", function()
    return pcall(rsa.generate, 1000) == false and pcall(rsa.generate, 256) == false
  end)
  check("a step that is not a function raises", function()
    --- @diagnostic disable-next-line: assign-type-mismatch -- the wrong type is the test
    return pcall(rsa.generate, 512, { step = 1 }) == false
  end)

  print("\nRunning RSA PKCS #1 v1.5 signature tests (RFC 8017 sections 8.2, 9.2)...")
  check("signs SHA-256 like OpenSSL", rsa.sign_pkcs1(key, MESSAGE, "sha256") == SIGNATURE_SHA256)
  check("signs SHA-512 like OpenSSL", rsa.sign_pkcs1(key, MESSAGE, "sha512") == SIGNATURE_SHA512)
  check("signs a SHA-1 digest like OpenSSL", rsa.sign_digest_pkcs1(key, "sha1", SHA1_DIGEST) == SIGNATURE_SHA1)
  check("signs the empty message like OpenSSL", rsa.sign_pkcs1(key, "", "sha256") == SIGNATURE_EMPTY)
  check(
    "signs 111 bytes with SHA-512 like OpenSSL",
    rsa.sign_pkcs1(key, string_rep("a", 111), "sha512") == SIGNATURE_111
  )
  check("a digest signs the same as its message", function()
    return rsa.sign_digest_pkcs1(key, "sha256", sha256.sha256(MESSAGE)) == SIGNATURE_SHA256
      and rsa.sign_digest_pkcs1(key, "sha512", sha512.sha512(MESSAGE)) == SIGNATURE_SHA512
  end)
  check("verifies SHA-256", rsa.verify_pkcs1(key, MESSAGE, SIGNATURE_SHA256, "sha256") == true)
  check("verifies SHA-512", rsa.verify_pkcs1(key, MESSAGE, SIGNATURE_SHA512, "sha512") == true)
  check("verifies a SHA-1 digest", rsa.verify_digest_pkcs1(key, "sha1", SHA1_DIGEST, SIGNATURE_SHA1) == true)
  check("verifies the empty message and 111 bytes", function()
    return rsa.verify_pkcs1(key, "", SIGNATURE_EMPTY, "sha256") == true
      and rsa.verify_pkcs1(key, string_rep("a", 111), SIGNATURE_111, "sha512") == true
  end)
  check("verifies with the public half of the key alone", function()
    return rsa.verify_pkcs1({ n = key.n, e = key.e }, MESSAGE, SIGNATURE_SHA256, "sha256") == true
  end)
  local small = rsa.private_key_from_der(SMALL_DER)
  check("a 512-bit key signs and verifies SHA-256", function()
    return small ~= nil
      and rsa.sign_pkcs1(small, MESSAGE, "sha256") == SIGNATURE_SMALL
      and rsa.verify_pkcs1(small, MESSAGE, SIGNATURE_SMALL, "sha256") == true
  end)
  local token = rsa.private_key_from_der(TOKEN_DER)
  check("signs a SHA-1 digest like a controller's own signing call", function()
    return token ~= nil and rsa.sign_digest_pkcs1(token, "sha1", TOKEN_DIGEST) == SIGNATURE_TOKEN_DIGEST
  end)
  check("verifies the controller's signature over a SHA-1 digest", function()
    return rsa.verify_digest_pkcs1(assert(token), "sha1", TOKEN_DIGEST, SIGNATURE_TOKEN_DIGEST) == true
  end)
  check("signing the SHA-1 of a digest differs from signing the digest", function()
    local hashed = bytes.from_hex("a8b93257fea90bba13ede78f0db2d81ae4173c19")
    return SIGNATURE_TOKEN_HASHED ~= SIGNATURE_TOKEN_DIGEST
      and rsa.sign_digest_pkcs1(assert(token), "sha1", hashed) == SIGNATURE_TOKEN_HASHED
      and rsa.verify_digest_pkcs1(assert(token), "sha1", TOKEN_DIGEST, SIGNATURE_TOKEN_HASHED) == nil
  end)
  check("a generated key signs and verifies", function()
    local signature = rsa.sign_pkcs1(generated, MESSAGE, "sha256")
    return signature ~= nil and rsa.verify_pkcs1(generated, MESSAGE, signature, "sha256") == true
  end)

  print("\nRunning RSA signature rejection tests...")
  local digest = sha256.sha256(MESSAGE)
  local info = SHA256_PREFIX .. digest

  --- Signs the EM 00 01 FF*ps 00 t without checking its shape.
  --- @param t string
  --- @param ps integer
  --- @return string
  local function forged(t, ps)
    return raw_sign(key, "\0\1" .. string_rep("\255", ps) .. "\0" .. t)
  end

  --- Whether SHA-256 verification of `signature` fails with a message containing `err_text`.
  --- @param signature string
  --- @param err_text string
  --- @return boolean
  local function rejected(signature, err_text)
    local ok, err = rsa.verify_pkcs1(key, MESSAGE, signature, "sha256")
    return ok == nil and err ~= nil and err:find(err_text, 1, true) ~= nil
  end

  check("the forgery helper makes a good signature when nothing is wrong", function()
    return rsa.verify_pkcs1(key, MESSAGE, forged(info, 128 - 3 - #info), "sha256") == true
  end)
  check("a signature of the wrong length is rejected", function()
    return rejected(SIGNATURE_SHA256:sub(2), "length") and rejected(SIGNATURE_SHA256 .. "\0", "length")
  end)
  check("a signature representative of at least n is rejected", function()
    return rejected(string_rep("\255", 128), "below the modulus")
      and rejected(bignum.to_bytes(key.n, 128), "below the modulus")
  end)
  check("a flipped message is rejected", function()
    return rejected(SIGNATURE_SHA256, "invalid signature") == false
      and select(2, rsa.verify_pkcs1(key, MESSAGE .. "x", SIGNATURE_SHA256, "sha256")) == "rsa: invalid signature"
  end)
  check("a changed signature is rejected", function()
    local last = SIGNATURE_SHA256:byte(128)
    return rejected(SIGNATURE_SHA256:sub(1, 127) .. string.char((last + 1) % 256), "invalid signature")
  end)
  check("a signature from another hash is rejected", function()
    return rejected(SIGNATURE_SHA512, "invalid signature")
  end)
  check("a first byte other than 0x00 is rejected", function()
    return rejected(raw_sign(key, "\1\1" .. string_rep("\255", 74) .. "\0" .. info), "invalid signature")
  end)
  check("a block type other than 1 is rejected", function()
    return rejected(raw_sign(key, "\0\2" .. string_rep("\255", 74) .. "\0" .. info), "invalid signature")
  end)
  check("a padding byte other than 0xFF is rejected", function()
    local padding = string_rep("\255", 30) .. "\254" .. string_rep("\255", 43)
    return rejected(raw_sign(key, "\0\1" .. padding .. "\0" .. info), "invalid signature")
  end)
  check("fewer than 8 padding bytes are rejected", function()
    return rejected(forged(info .. string_rep("\0", 128 - 10 - #info), 7), "invalid signature")
  end)
  check("a DigestInfo with another hash's OID is rejected", function()
    local other = SHA256_PREFIX:sub(1, 12) .. "\3" .. SHA256_PREFIX:sub(14) .. digest
    return #other == #info and rejected(forged(other, 74), "invalid signature")
  end)
  check("bytes after the DigestInfo are rejected", function()
    return rejected(forged(info .. "\0", 73), "invalid signature")
      and rejected(forged(info .. "\255", 73), "invalid signature")
  end)
  check("a bare digest without its DigestInfo is rejected", function()
    return rejected(forged(digest, 128 - 3 - 32), "invalid signature")
  end)
  check("a key too small for the DigestInfo is refused when signing", function()
    local signature, err = rsa.sign_pkcs1(assert(small), MESSAGE, "sha512")
    return signature == nil and err == "rsa: modulus too short for this signature block"
  end)
  check("a key too small for the DigestInfo is refused when verifying", function()
    local ok, err = rsa.verify_pkcs1(assert(small), MESSAGE, "\0" .. string_rep("\1", 63), "sha512")
    return ok == nil and err == "rsa: modulus too short for this signature block"
  end)
  check("an unsupported hash is refused", function()
    --- @diagnostic disable-next-line: param-type-mismatch -- the wrong value is the test
    local _, e1 = rsa.sign_pkcs1(key, MESSAGE, "md5")
    --- @diagnostic disable-next-line: param-type-mismatch -- the wrong value is the test
    local _, e2 = rsa.sign_pkcs1(key, MESSAGE, "sha1")
    --- @diagnostic disable-next-line: param-type-mismatch -- the wrong value is the test
    local _, e3 = rsa.sign_digest_pkcs1(key, "sha384", string_rep("d", 48))
    --- @diagnostic disable-next-line: param-type-mismatch -- the wrong value is the test
    local _, e4 = rsa.verify_pkcs1(key, MESSAGE, SIGNATURE_SHA256, "md5")
    return e1 == "rsa: unsupported hash md5"
      and e2 == "rsa: unsupported hash sha1"
      and e3 == "rsa: unsupported hash sha384"
      and e4 == "rsa: unsupported hash md5"
  end)
  check("a digest of the wrong length is refused", function()
    local signature, err = rsa.sign_digest_pkcs1(key, "sha256", SHA1_DIGEST)
    local ok, verr = rsa.verify_digest_pkcs1(key, "sha1", string_rep("d", 32), SIGNATURE_SHA1)
    return signature == nil
      and err == "rsa: digest is not 32 bytes"
      and ok == nil
      and verr == "rsa: digest is not 20 bytes"
  end)
  check("a message that is not a string is refused", function()
    --- @diagnostic disable-next-line: param-type-mismatch -- the wrong type is the test
    local signature, err = rsa.sign_pkcs1(key, 1, "sha256")
    return signature == nil and err == "rsa: message must be a string"
  end)
  check("a signature that is not a string is rejected", function()
    --- @diagnostic disable-next-line: param-type-mismatch -- the wrong type is the test
    return rejected(nil, "length")
  end)

  print("\nRunning RSA internal tests...")
  check("modular inverse", function()
    local inv = internal.mod_inverse(bignum.from_number(3), bignum.from_number(11))
    return inv ~= nil and bignum.equals(inv, bignum.from_number(4))
  end)
  check("no inverse when not coprime", internal.mod_inverse(bignum.from_number(6), bignum.from_number(9)) == nil)
  check("small remainder across limbs", function()
    local n = bignum.from_hex("123456789abcdef0123456789")
    return internal.small_mod(n, 2039) == tonumber(bignum.to_hex(bignum.mod(n, bignum.from_number(2039))), 16)
  end)

  print(string.format("\nRSA: %d/%d tests passed", passed, total))
  return passed == total
end

return selftest
