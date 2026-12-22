import pytest

import main


def test_authorize_all_modules_cannot_combine_with_explicit_modules():
    with pytest.raises(SystemExit):
        main.run([
            '--scope', '10.0.0.1',
            '--authorize-all-modules',
            '--authorize-module', 'unix/ftp/proftpd_modcopy_exec',
            '--no-serve',
        ])