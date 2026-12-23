{ pkgs, mkBundle }:

let
  first = pkgs.writeText "first-payload" "first payload\n";
  second = pkgs.writeText "second-payload" "second payload\n";
  bundle = mkBundle {
    name = "test-update";
    version = "1";
    manifest = {
      update-type = "full";
      products = [ "test-device" ];
      payloads = [
        {
          filename = "nested/first payload";
          delivery = {
            type = "slot";
            slot = "custom-system";
          };
          block-encoding = {
            chunker = "casync-64";
            deduplicate = true;
          };
        }
        {
          filename = "second";
          block-encoding.chunker = "fixed-64";
          delivery = {
            type = "slot";
            slot = "custom-boot";
          };
        }
      ];
    };
    payloads = {
      "nested/first payload" = first;
      inherit second;
    };
  };
in
# Verify that bundling preserves multiple payloads, nested filenames, delivery
# settings, and the version and products, which unpacking takes from the header.
pkgs.runCommand "bundle-round-trip"
  {
    nativeBuildInputs = bundle.nativeBuildInputs ++ [ pkgs.python3 ];
  }
  ''
    expected_hash=$(cat ${bundle}/test-update.rugixb-hash)
    actual_hash=$(rugix-bundler hash ${bundle}/test-update.rugixb)
    test -n "$expected_hash"
    test "$actual_hash" = "$expected_hash"
    rugix-bundler unpack ${bundle}/test-update.rugixb unpacked
    cmp ${first} 'unpacked/payloads/nested/first payload'
    cmp ${second} unpacked/payloads/second
    python3 - <<'PY'
    import tomllib
    with open("${bundle.manifestFile}", "rb") as source:
        expected = tomllib.load(source)
    with open("unpacked/rugix-bundle.toml", "rb") as source:
        actual = tomllib.load(source)
    assert actual == expected, (actual, expected)
    assert actual["version"] == "1", actual
    assert actual["products"] == ["test-device"], actual
    PY
    touch "$out"
  ''
