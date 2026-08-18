rule SuspiciousPasswordString
{
    strings:
        $password = "password"

    condition:
        $password
}