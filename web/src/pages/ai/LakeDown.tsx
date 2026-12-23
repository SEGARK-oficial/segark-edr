

export function LakeDown({ what }: { what: string }) {
  return (
    <p className="state state-warning" role="status">
      O Data Lake está indisponível agora; {what} aparece quando ele voltar.
    </p>
  );
}
