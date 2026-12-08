# Golden images (Linux)

A golden image is a machine prepared once and copied many times (VM templates, cloud images, VDI masters). The agent
on the image must **never enroll from the image itself**. Each copy must enroll on its first boot as a new device.
Otherwise every copy carries the same device key and session, and the platform treats them as clones
([device-identity.md](device-identity.md)).

The agent side is `sensor-installer prepare-image` (agent repository, `docs/IMAGEM_MODELO.md`). This page covers
what the platform expects and which credential to leave on the image.

## Flow

1. Install the agent on the image as usual: install link, package with an onboarding file, or Ansible. It enrolls
   once, which is enough to check the installation. Delete that device in the console after sealing.
2. Create the image's enrollment token (below) and copy it to the image as a root-only file (`0600`).
3. Seal the image:

   ```sh
   sudo /opt/sensor-spl/bin/sensor-installer prepare-image --enroll-token-file /root/image.token
   sudo rm -f /root/image.token
   sudo poweroff           # capture the image without booting it again
   ```

   `prepare-image` stops the agent, wipes its identity (credential, device key, queues) and leaves the token for
   the copies. It also records what the image is (`image-template.json`: hostname and the per-component hashes of
   the `machine-id` and of the physical NICs) and empties `/etc/machine-id`.
4. Each copy boots, gets a new `machine-id` from systemd, and its agent enrolls with the token. The copy then
   appears as a new device in the token's group.

The image booted again for maintenance does not enroll: its agent sees the same hostname and NIC, stays up without
registering and says so in `systemctl status sensor-agentd`. Run `prepare-image` again before capturing it, because
the boot made a new `machine-id`.

A copy that still has the image's `machine-id` (the file was neither emptied nor regenerated) does not enroll
either. The platform treats an equal `machine_id` as the same host, so such copies would replace one another
(`possible_clone_of`, then `410 device_superseded`). The agent waits until the id is regenerated
(`systemd-machine-id-setup`, cloud-init, `virt-sysprep`) and then enrolls within 30 s.

## Which token

| Credential | Lifetime | Fit for an image |
|---|---|---|
| Install link (the one-line script) | single-use grant per script | **No.** It installs the image. Copies cannot reuse it. |
| Onboarding file (`/install/onboarding.json`) | multi-use, at most 7 days | For a batch of copies made right after sealing. |
| Enrollment token (**Instalação** page, "Tokens de registro (avançado)") | multi-use, up to 365 days (capped by "Validade máxima dos tokens de instalação") | **Yes**, for an image kept in a catalog. |

For an image, set the token's group to the copies' group, a use limit of at least the number of copies, and a
lifetime longer than the image's. An expired or revoked token leaves new copies running without enrollment. To fix
that, boot the image, run `prepare-image` with a new token, and capture it again. Revoking the token never touches
copies already enrolled.

Copies use their own device identity from the first boot (`pop` v2, rotating sessions). Restoring a copy's snapshot
is handled by the snapshot recovery in [device-identity.md](device-identity.md).

## Limits

* **Non-persistent VDI** (the desktop goes back to the image at every logoff or boot): every boot is a new copy and
  a new device. There is no hardware-stable identity or automatic clean-up of ephemeral devices yet, so delete the
  offline ones in the console.
* **Windows**: this flow is for the Linux agent. Windows images are prepared with sysprep; the agent-side flow is
  not documented yet.
* An image captured **without** `prepare-image` carries one key to every copy. Only the fingerprints tell the copies
  apart (a clone verdict for the administrator), and the token is not there to enroll them as new devices.
