//// The reference implementation's datum fixtures
//// (`pubsub-node/tests/fixtures/datums/`), copied here: each decodes into
//// the type a validator reads and passes the layout check, so a datum the
//// node reads and a datum a validator accepts have one shape.

use aiken/cbor
use pubsub/layout
use pubsub/types.{
  Endpoint, HostName, Ipv4, Ipv6, NodeRegistration, Parameters,
  TopicRegistration,
}

const parameters_fixture =
  #"d8798bd87982581caaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa581cbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb190e10001903e8d87a82191c2005d87a81d87981581ccccccccccccccccccccccccccccccccccccccccccccccccccccccccc1902581a0001fbd01a05f5e10002d87a8400001a00015180198700"

const node_fixture =
  #"d8798a5820000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1fd87981581cdddddddddddddddddddddddddddddddddddddddddddddddddddddddd82582001010101010101010101010101010101010101010101010101010101010101015820020202020202020202020202020202020202020202020202020202020202020282d87982d87a81447f000001190fa1d87982d879814c6e6f64652e6578616d706c65190fa11a05f5e10003d879805840eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeed8798000"

const topic_fixture =
  #"d8798758200101010101010101010101010101010101010101010101010101010101010101d87981581cddddddddddddddddddddddddddddddddddddddddddddddddddddddddd87a8282d879820058200909090909090909090909090909090909090909090909090909090909090909d879820458200a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0102d87a8109d8798000"

const topic_indefinite_fixture =
  #"d8799f58200101010101010101010101010101010101010101010101010101010101010101d8799f581cddddddddddddddddddddddddddddddddddddddddddddddddddddddddffd87a9f9fd8799f0058200909090909090909090909090909090909090909090909090909090909090909ffd8799f0458200a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0affff01ff02d87a9f09ffd8798000ff"

test the_parameters_fixture_is_read() {
  expect Some(data) = cbor.deserialise(parameters_fixture)
  expect p: Parameters = data
  layout.parameters(p)
}

test the_node_fixture_is_read() {
  expect Some(data) = cbor.deserialise(node_fixture)
  expect n: NodeRegistration = data
  layout.node(n) && n.endpoints == [
    Endpoint { host: Ipv4(#"7f000001"), port: 4001 },
    Endpoint { host: HostName("node.example"), port: 4001 },
  ]
}

test the_topic_fixtures_are_read() {
  expect Some(definite) = cbor.deserialise(topic_fixture)
  expect Some(indefinite) = cbor.deserialise(topic_indefinite_fixture)
  expect t: TopicRegistration = definite
  expect u: TopicRegistration = indefinite
  layout.topic(t) && t == u
}

// What a validator writes, the node reads back: Plutus serialises with
// indefinite arrays, which the reader accepts.
test what_is_written_reads_back() {
  expect Some(data) = cbor.deserialise(node_fixture)
  expect n: NodeRegistration = data
  expect Some(again) = cbor.deserialise(cbor.serialise(n))
  expect m: NodeRegistration = again
  m == n
}

test a_host_name_is_letters_digits_hyphens_and_dots() {
  and {
    layout.host(HostName("a-b.c9")),
    !layout.host(HostName("")),
    !layout.host(HostName("a_b")),
    !layout.host(HostName("a b")),
    !layout.host(HostName(#"c3a9")),
  }
}

test an_address_has_its_length() {
  and {
    layout.host(Ipv4(#"0a000001")),
    !layout.host(Ipv4(#"0a0000")),
    layout.host(Ipv6(#"00000000000000000000000000000001")),
    !layout.host(Ipv6(#"0a000001")),
  }
}

test a_port_is_one_to_65535() {
  and {
    layout.endpoint(Endpoint { host: Ipv4(#"0a000001"), port: 65535 }),
    !layout.endpoint(Endpoint { host: Ipv4(#"0a000001"), port: 0 }),
    !layout.endpoint(Endpoint { host: Ipv4(#"0a000001"), port: 65536 }),
  }
}

test an_integer_fits_in_64_bits() {
  and {
    layout.unsigned(18446744073709551615),
    !layout.unsigned(18446744073709551616),
    !layout.unsigned(-1),
    !layout.positive(0),
  }
}
