import assert from 'node:assert/strict';
import test from 'node:test';
import * as bitcoin from 'bitcoinjs-lib';

import {
  buildDepositScript,
  buildReclaimScript,
  buildTaprootOutput,
  depositCommitment,
  deriveLocalSignerKeys,
  parseCliOptions,
  recipientHex,
  verifyLedgerAddress,
} from './index.js';

const EXPECTED_SIGNER_KEYS = [
  '34797b01603a5ac1b06ab32c95b736793254d79340e7e846651906417572b767',
  '4bca274074efe78938d3c58eb76980fa76059a7237287922a68134b132dffe8f',
  '679003b9289b2f2db7b9557cb835a9d3b44e325ea5bf8cfb19330755f1a55f6a',
];

test('parses options forwarded through the pnpm argument separator', () => {
  assert.deepEqual(
    parseCliOptions([
      '--deposit',
      '--',
      '--amount',
      '100000',
      '--max-fee',
      '0',
      '--lock-time',
      '10',
    ]),
    {
      deposit: true,
      amount: '100000',
      'max-fee': '0',
      'lock-time': '10',
    },
  );
});

test('derives the same /0/0 keys as the sbtc crate', () => {
  assert.deepEqual(
    deriveLocalSignerKeys().map((key) => key.toString('hex')),
    EXPECTED_SIGNER_KEYS,
  );
});

test('constructs the same v2 deposit output as the sbtc crate', () => {
  const serializedRecipient = recipientHex('ST3497E9JFQ7KB9VEHAZRWYKF3296WQZEXBPXG193');
  assert.equal(serializedRecipient, '051ac893b9327dcf35a76e8abf8e7a6f18926e5feeea');

  const commitment = depositCommitment(0, serializedRecipient);
  assert.equal(
    commitment.toString('hex'),
    '0536764d07daddf86d9b6ce7bb950dc5c74d40b6b619095152a3634c9ff36d20',
  );

  const { script: depositScript } = buildDepositScript({
    signerKeys: deriveLocalSignerKeys(),
    signaturesRequired: 2,
    commitment,
  });
  assert.equal(
    depositScript.toString('hex'),
    '82012088a8200536764d07daddf86d9b6ce7bb950dc5c74d40b6b619095152a3634c9ff36d2088' +
      '2034797b01603a5ac1b06ab32c95b736793254d79340e7e846651906417572b767ac' +
      '204bca274074efe78938d3c58eb76980fa76059a7237287922a68134b132dffe8fba' +
      '20679003b9289b2f2db7b9557cb835a9d3b44e325ea5bf8cfb19330755f1a55f6aba529c',
  );

  const ledgerKey = Buffer.from(
    '62c0a046dacce86ddd0343c6d3c7c79c2208ba0d9c9cf24a6d046d21d21f90f7',
    'hex',
  );
  const reclaimScript = buildReclaimScript(10, ledgerKey);
  assert.equal(
    reclaimScript.toString('hex'),
    '5ab2692062c0a046dacce86ddd0343c6d3c7c79c2208ba0d9c9cf24a6d046d21d21f90f7ac',
  );

  const output = buildTaprootOutput(depositScript, reclaimScript);
  assert.equal(
    output.address,
    'bcrt1p8hdnzq45zvcasfvcm0wc5v8jhk2ez5yfp0vpvfvtc8ujtqkzsprq5ejal3',
  );
});

test('accepts Ledger testnet and Bitcoin Core regtest addresses for the same output', () => {
  const ledgerAddress =
    'tb1pcr2nyf6tehvk7tjaryv5urhl7txr8a69v5zsth7ffvrckv3k9swszz8vqp';
  const regtestAddress =
    'bcrt1pcr2nyf6tehvk7tjaryv5urhl7txr8a69v5zsth7ffvrckv3k9sws0md24m';
  const expectedScriptPubKey = bitcoin.address.toOutputScript(regtestAddress, bitcoin.networks.regtest);

  assert.doesNotThrow(() => verifyLedgerAddress(ledgerAddress, expectedScriptPubKey));
});
