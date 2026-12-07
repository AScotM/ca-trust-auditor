import pathlib
import tempfile
import unittest
import os
import main


class AuditorTests(unittest.TestCase):
    def test_limit(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / 'data'
            path.write_bytes(b'1234')
            self.assertEqual(main.bounded_read(path, 4), b'1234')
            with self.assertRaises(ValueError):
                main.bounded_read(path, 3)

    def test_fifo(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / 'fifo'
            os.mkfifo(path)
            with self.assertRaises(ValueError):
                main.bounded_read(path, 10)

    def test_terminal(self):
        self.assertNotIn('\x1b', main.safe_text('\x1b[2J'))

    def test_csv(self):
        self.assertEqual(main.csv_safe(' =1+1'), "' =1+1")

    def test_openssl_off(self):
        self.assertEqual(main.openssl_details(b'', 'off'), {})

    def test_integrity(self):
        self.assertEqual(main.inspect_bundle_integrity({'files': [{'path': '/missing', 'sha256': 'abc', 'bytes': 3}]})[0]['sha256'], 'abc')


if __name__ == '__main__':
    unittest.main()
