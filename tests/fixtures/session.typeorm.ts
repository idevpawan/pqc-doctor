export class Session {
  @Column({ type: 'decimal', precision: 10, scale: 2 })
  amount!: string;

  @Column({ type: 'varchar', length: 255 })
  refreshToken!: string;

  @Column({ name: 'public_key', type: 'varchar', length: 512 })
  publicKey!: string;
}

declare function Column(...args: unknown[]): PropertyDecorator;
